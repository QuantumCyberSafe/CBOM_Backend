# M0: baseline snapshot report

**Status:** M0 is complete. Only test files were added. No application source, database schema, API behaviour or calculation was changed.

## 1. What was added

| File | Purpose |
|---|---|
| `tests/contract/__init__.py` | Package marker |
| `tests/contract/harness.py` | Records responses, normalises values that change on every run, and compares snapshots (see §3) |
| `tests/contract/test_existing_api_contract.py` | 5 contract tests |
| `tests/contract/snapshots/api_responses.json` | Before-change responses: 90 request steps covering all 35 HTTP operations (32 under `/api/v1`, plus `/health`, `/api/v1/openapi.json` and `/docs`), both success and error paths |
| `tests/contract/snapshots/auth_matrix.json` | For every operation, the result with: no token, an invalid token, viewer, analyst, and an admin from another tenant. Also covers other-tenant IDs sent inside request bodies. |
| `tests/contract/snapshots/openapi_schema.json` | Every request and response schema (`paths` and `components`) |
| `tests/contract/snapshots/engine_behaviour.json` | Outputs of `identify()` for 37 algorithms, `parse_cipher_suite` for 13 suites, and TLS version status |
| `tests/contract/snapshots/license_contract.json` | Licence lifecycle: not_activated → activate → active, signed with an Ed25519 test key |

The previous count of "34 operations" listed `/docs` and `openapi.json` as one row. The true count is 35 and all 35 are covered. The test fails if any operation in `EXISTING_OPERATIONS` has no snapshot.

### What the response snapshots capture
- **Auth:**
  - register: ok, duplicate (409), short password (422), extra field (422)
  - login: ok, bad password (401), unknown user (401), deactivated user (401)
  - `/me`, user CRUD, self-delete (409)
- **Licence and configurations:** licence endpoints; configuration CRUD, validation (inline, stored, and missing arguments)
- **Scans:**
  - create, ad-hoc create, both sources given (422), no source given (422)
  - list, status filter, paging, `page_size=501` (422)
  - status, cancel, delete
- **Assets and findings:** assets with every filter; findings with 7 filters
- **Recommendations:** before generation, generate, generate for a subset, after generation, by finding
- **Outputs:** CBOM, summary, CSV, JSON, HTML report, PQ readiness, each with its download variant
- **Queued-scan guards (409):** PQ readiness, CBOM, generate, delete while running; then cancel a queued scan and confirm the worker ends it as `cancelled`

### Calculation behaviour captured
Every severity, finding, asset classification and PQ-readiness percentage, plus the CBOM components and summary counts produced for the fixture scan.

## 2. Test results

| Run | Result |
|---|---|
| Before M0 | **136 passed, 5 skipped** (live tests) |
| After M0, full suite | **141 passed, 5 skipped** (the 136 original tests plus 5 new contract tests) |
| Determinism | 16 consecutive passes of the contract tests, with snapshots regenerated between cycles |
| Mutation check | The harness correctly **failed** on each of these injected changes: <br>• a severity change<br>• a removed field<br>• a swapped finding order<br>• a changed asset class<br>• a removed asset<br>• a changed PQ percentage<br>• a removed CBOM component<br>• a changed status code<br>• a changed error code<br>• a changed CSV row<br>It correctly **allowed** an added field (`risk_level`) as additive. |

**Rule:** extra keys are allowed; removed keys and changed values fail. New fields from later modules therefore pass, but no existing field or value can change unnoticed.

**To refresh snapshots** (only with your approval): `QSAFE_UPDATE_CONTRACT_SNAPSHOTS=1 pytest tests/contract`

## 3. Harness normalisation (in the test code only)

| Volatile value | Handling |
|---|---|
| UUIDs, JWTs, SHA-256 digests | Replaced with placeholders |
| Run-time timestamps | Replaced with `<timestamp>`. Timestamps that are data (e.g. certificate dates) are kept. |
| Engine clock | Fixed at `PINNED_NOW` (2026-12-10 12:00 UTC) |
| `duration_seconds`, `request_id`, `access_token`, `latency_ms`, `task_id`, `license_id` | Treated as volatile and not compared |
| Lists whose order varies between runs (G-09/G-10) | Compared by identity key (`bom-ref`, `asset_id`, `algorithm`), or sorted (`history`, `provider_runs`) |
| HTML report | The embedded data JSON is canonicalised and hashed. The "Generated … UTC" footer is removed. Markup fragments are sorted and hashed. Headings are kept. |

## 4. Pre-existing issues found during M0 (not fixed; your approval needed)

| ID | Issue | Proposed fix |
|---|---|---|
| **G-08** | Time bomb: `tests/regression/test_fixture_snapshot.py` uses the real clock, and a fixture certificate expires on 2026-12-28. Simulated with the clock fixed at 2026-12-29: the test **fails** (high 23→25, low 33→31). It will start failing for real in **17 days**. A second certificate (2027-07-01) will flip around June 2027. | Fix the clock in that test (a test-only change) |
| **G-09** | Assets are sorted only by `(asset_type, asset_name)`, which is not unique. Paged asset lists can skip or repeat rows at page boundaries. | Add `asset_id` as a final tie-breaker. The same rows are returned in a stable order, so it is additive. |
| **G-10** | Parallel network probes make output order vary between runs: CBOM component order (so the CBOM's byte-level SHA-256 differs for identical scans), status history, HTML row order, and the order of tied top-N entries in PQ readiness. | Sort deterministically before output. This changes ordering only, not content. |

The two G-02 behaviours are recorded in the snapshot (`provider_config_ids_changed: true`) so M1 can show the change deliberately.

## 5. Open decisions D-11, D-12 and D-13: exact proposals

### D-11: Backend for the 5 placeholder screens
The 5 placeholder screens are: cryptographic-assets, supply-chain, attack-surface, key-intelligence and remediation-center.

**Proposal:** do not build new engines for them. Back each screen with read-only views over data that already exists:

| Screen | Backed by | New code |
|---|---|---|
| Cryptographic Assets | Existing `GET /scans/{id}/assets` (plus the D-13 search) | None (frontend only) |
| Attack Surface | `GET /scans/{id}/attack-surface`: assets grouped by `exposure` and endpoint, joined to findings (M4) | 1 read-only aggregation service and endpoint |
| Key Intelligence | `GET /scans/{id}/keys`: assets with `key_metadata`, rotation and storage (M3) | 1 read-only filter view |
| Supply Chain | `GET /scans/{id}/dependencies`: the libraries/applications from the CBOM `dependencies` and `asset_type=library` (M3) | 1 read-only view. Labelled "crypto dependencies only, no SBOM". |
| Remediation Center | Existing findings plus recommendations plus triage (M6). No execution actions. | Triage only (already planned) |

- **Impact:** 3 new GET endpoints, no new tables, no change to existing endpoints.
- **Alternative:** keep the screens as "Coming soon" in Phase 1. This has zero backend impact.

### D-12: Connectors the frontend shows but the backend does not support
**Proposal:** `GET /connectors/catalog` returns every frontend connector type. Unsupported ones carry `supported: false`, `status: "unavailable"` and a reason. Creating a configuration for an unsupported provider still returns the existing 422.

- **Impact:** 1 new read-only endpoint with a static catalogue (M3).
- **Unchanged:** the existing provider enum, validation and collectors.
- **Frontend:** disables those cards.

### D-13: Free-text search on assets
**Proposal:** widen the existing `q` parameter. Today it matches `asset_name` and `algorithm` (corrected; an earlier draft said `location`); it would also match `asset_id` and `algorithm_family` (case-insensitive substring).

- **Impact:** a one-line query change in M3. Results can only *grow* for a given `q`, never shrink.
- **Contract effect:** the M0 snapshot for the `q` filter stays green if the fixture `q` value matches no extra rows. If it does match extra rows, the diff will show the change explicitly for your approval.
- **Alternative, if you want `q` frozen:** add a new `search` parameter instead and leave `q` unchanged (zero contract risk).

## 6. Implementation sequence (each module needs your review before the next starts)

| Module | Content | DB change (additive only) | Gate |
|---|---|---|---|
| **M1** | **G-01:** SSRF fix. Resolve hostnames, deny private, reserved and metadata IP ranges, and pin the resolved IP for the connection to block DNS rebinding.<br>**G-02:** update configurations in place so IDs stay stable.<br>Optionally G-08, G-09 and G-10 if approved. | None | M0 contracts green. The expected diff, `provider_config_ids_changed` true→false, is shown to you. |
| **M2** | CORS settings, frontend API client and auth, dashboard aggregation endpoint (single scan, latest by default, D-1) | None | Contracts plus new tests |
| **M3** | Connector catalogue (D-12), inventory and asset additive fields, `q` (D-13), keys and dependencies views, `discovered_resources` and `collection_errors` read access (G-04) | `display_metadata` column | Same |
| **M4** | On-demand TLS scanner (SSRF-protected, rate-limited, time-limited), attack surface view, curated threat-intel catalogue (D-7) | None | Same |
| **M5** | Scoring engines (after S-1…S-14 approval), `score_assessments`, `asset_context`, `agility_attestation`, migration plans (planning only) | New tables | Plus the scoring unit tests from the mapping doc |
| **M6** | Security policies (assessment only, no enforcement), finding triage, NIST compliance view | Policy, triage tables | Same |
| **M7** | Notifications, activity logs (analyst/admin, tenant-scoped, PII-masked; D-8), Copilot backed by Groq (read-only) | `notification_reads` | Same |
| **M8** | HTML reports (D-6), final frontend wiring, full regression run | None | Full suite plus contracts |

All migrations are additive. No table or column is dropped or renamed.
