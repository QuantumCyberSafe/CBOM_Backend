# M1: security and determinism fixes (G-01, G-02, G-08, G-09, G-10)

**Status:** finished. Waiting for review; M2 has not started.

**Database changes:** none. No migration, table or column was added, removed or renamed.

**Unchanged:**
- API URLs, methods and request/response schemas.
- Finding rules and severities, PQ-readiness formulas and counts.
- CBOM content, authentication and tenant isolation.
- Credential encryption and the cloud collectors.

## 1. Changed files

| File | Change |
|---|---|
| `app/scanners/network/target_policy.py` | **New.** Target policy: address classification, hostname resolution with validation of every returned address. |
| `app/scanners/network/collector.py` | Policy applied when targets are expanded. `SocketTransport` resolves, validates and pins one IP per hostname, and every connection goes through `_connect`. Denied targets are recorded. Per-probe buffers are flushed in probe order (G-10). |
| `app/core/config.py` | 2 new settings: `NETWORK_ALLOW_LOOPBACK_TARGETS=false` and `NETWORK_ALLOW_PRIVATE_TARGETS=true`. |
| `app/ai/groq_client.py` | `follow_redirects=False` is now explicit. This was already the httpx default, so behaviour is unchanged. |
| `app/services/configuration_service.py` | New `_update_providers`: provider rows are updated in place (G-02). The create path is unchanged. |
| `app/api/v1/scans.py` | The asset list sort has `asset_id` added as the final key (G-09). |
| `app/engine/pq_readiness.py` | New `_ranked`: top-N lists break ties by algorithm name (G-10). Counts are unchanged. |
| `app/services/scan_runner.py` | Provider results are ordered by configuration entry index. Previously they were ordered by a `(provider_config_id, provider)` lookup, which collided for ad-hoc scans with repeated providers (G-10). |
| `tests/regression/test_fixture_snapshot.py` | The scan clock is pinned to the snapshot instant 2026-12-10 12:00 UTC (G-08). Assertions are unchanged. |
| `tests/integration/test_network_local_tls.py` | Opts in to loopback (`app_settings=SimpleNamespace(network_allow_loopback_targets=True)`), because loopback is now denied by default. Assertions are unchanged. |
| `tests/contract/test_existing_api_contract.py` | The `assets.get` step now fetches the same baseline asset by its (deterministic) ID instead of "first item in the list" (see §5). |
| `tests/contract/snapshots/api_responses.json` | One line changed: the approved G-02 value. |
| `tests/contract/snapshots_pre_m1/api_responses.json` | **New.** Copy of the pre-M1 baseline, kept for audit. |
| `tests/unit/test_network_target_policy.py` | **New.** 49 tests (G-01). |
| `tests/integration/test_m1_fixes.py` | **New.** 13 tests (G-02, G-08, G-09, G-10). |
| `docs/m0_baseline_report.md` | Corrected a factual error in the D-13 text: `q` matches `asset_name` and `algorithm`. |

## 2. The fixes

### G-01: network scanner SSRF, DNS rebinding and redirects

**What was wrong:**
- Hostname targets were never checked against `NETWORK_DENIED_TARGETS`.
- Each of the roughly 10–40 handshakes per endpoint resolved the name again, so a DNS answer could change between checks (DNS rebinding).

**What happens now:**

1. **Resolved addresses are checked, not strings.**
   - IP literals and CIDR ranges are checked when targets are expanded.
   - Hostnames are resolved with `getaddrinfo`, and **every** returned address must pass. A mixed answer such as `[8.8.8.8, 127.0.0.1]` is rejected as a whole.
   - Numeric and alternative forms resolve to an address and are then checked: `2130706433`, `0x7f.1`, `127.1`, `localhost`.
   - Addresses hidden inside IPv6 are unwrapped and checked: IPv4-mapped, 6to4, Teredo. The NAT64 form is reserved and therefore denied.

2. **DNS-rebinding protection.** The first validated address is pinned for the whole collection run. All port checks, version and cipher handshakes, the trust handshake and the SSH probe connect to that pinned IP; DNS is queried once per hostname. SNI and the certificate hostname check still use the hostname, so TLS results are unchanged.

3. **Policy:**

   | Class | Default | Configurable |
   |---|---|---|
   | Cloud metadata (169.254.169.254, 169.254.170.2, fd00:ec2::254, 100.100.100.200, 168.63.129.16), link-local, unspecified, multicast, reserved/broadcast | **denied** | no |
   | Loopback (127/8, ::1) | **denied** | `NETWORK_ALLOW_LOOPBACK_TARGETS=true` |
   | Private (RFC 1918, ULA, CGNAT) | allowed (scanning internal estates is this collector's purpose) | `NETWORK_ALLOW_PRIVATE_TARGETS=false` |
   | `NETWORK_DENIED_TARGETS` CIDRs | denied (as before) | yes |

4. **Visible denials.**
   - A denied literal or range is recorded as a `network_target` resource with status `skipped` and the detail "address(es) excluded by network target policy: <reason>".
   - A denied hostname is recorded as a `skipped` endpoint plus an `invalid_configuration` error.
   - Nothing is connected in either case. A denial is never reported as "port closed".

5. **Redirects.**
   - The network scanner speaks only raw TLS and SSH and has no HTTP client, so it cannot follow a redirect. A test enforces this.
   - The only outbound HTTP client (Groq) now sets `follow_redirects=False` explicitly, and a test checks that a 302 pointing at a metadata address is not followed.
   - Git clone is a separate path; see §7.

**Intentional behaviour change:** loopback targets (`127.0.0.1`, `localhost`) are now denied unless the operator opts in. Before M1 they were scanned. Only the existing local-TLS test used loopback, and it now opts in.

**Also improved:** target expansion stops as soon as it passes `NETWORK_MAX_HOSTS`, instead of first building the full host list (for example 16 million strings for a /8). The same error is raised.

### G-02: stable provider configuration IDs

**What was wrong:** `PUT /scans/configurations/{id}` deleted and recreated every provider row, so every update produced new IDs.

**What happens now:**
- Each incoming provider entry is matched to the existing row with the same `(provider, label)`, in position order. Duplicate labels pair up first-to-first.
- A matched row is updated in place: position, enabled, auth method, settings and credential reference. Its `id` and `created_at` are unchanged.
- An unmatched existing row is removed, as before. An unmatched incoming entry gets a new row and ID, as before.

**Credential handling is identical to before:**
- New secrets create a new encrypted reference.
- With no secrets supplied, the previous reference for the same `(provider, label)` is kept.
- Orphaned references are still deleted.

**Effect on related data:**
- Stored validation (`validate-credentials` with `provider_config_id`) keeps working after an update.
- Scan snapshots keep pointing at live IDs.
- Tenant scoping is unchanged: another tenant's PUT returns 404 and leaves the configuration untouched.

**Limitation:** renaming a provider's `label` is treated as remove-and-add, so the renamed entry gets a new ID. A body field to match by explicit `id` would be an additive option for M2/M3 if the frontend needs label renames.

### G-08: clock-dependent regression test

- The regression test now pins `scan_runner._now` to the instant the snapshot was taken (2026-12-10 12:00 UTC). Expected values are unchanged.
- **Production expiry behaviour is not modified.** A new test shows that the same certificate is "expiring soon" for a scan on 2026-12-10 and "expired" for a scan on 2026-12-29, so expiry is still evaluated against the scan start time.

### G-09: deterministic asset pagination

- The order is now `(asset_type, asset_name, asset_id)`.
- `(scan_id, asset_id)` is unique (constraint `uq_asset_scan_asset`), so this is a total order: pages can no longer skip or repeat rows.
- The same rows come back. Only the order among rows that tie on type and name is now defined.

**Test:** all asset names in a scan are forced to the same value, then the list is paged at sizes 1, 3, 7 and 10. The concatenated pages equal the full list exactly, with no gaps or duplicates. A filtered variant is also tested.

### G-10: deterministic output ordering

| Cause of the varying order | Fix |
|---|---|
| Parallel network probes appended to the shared context in the order threads finished | Each probe writes into its own buffer. Buffers are flushed in probe order, which follows the configured target and port order. Partial results are still flushed when a scan is cancelled. |
| Results from several providers in one ad-hoc scan were sorted by a key that collided for a repeated provider | Results are sorted by configuration entry index |
| PQ-readiness top-N relied on `Counter.most_common` insertion order for ties (which also decided the cut-off at 10) | Sorted by (count descending, name). Counts and formulas are unchanged. |

**Result:** the same collected results produce **byte-identical** CBOM, summary, findings CSV, findings JSON and HTML. This was verified with random thread delays across 4 runs, and the test **fails** when run against the pre-M1 collector.

The CBOM `serialNumber` comes from the scan ID (one per document, as CycloneDX requires), so two different scans still have different serials. Everything else in the document is identical in content and order.

**Not changed on purpose:** the scan status `history` stays in real event-time order. It is an audit timeline, and putting it into an artificial order would misreport it.

## 3. New and modified tests

**New: 62 tests.**

*`tests/unit/test_network_target_policy.py` (49):*
- 15 always-denied address forms, plus loopback, private, public and configured-deny cases.
- Settings defaults.
- DNS checks: metadata answers, mixed answers, numeric loopback forms, literals resolved without a DNS query.
- **DNS rebinding:** the first DNS answer is public and later answers point at metadata. All 5 connections go to the first IP, and DNS is queried once.
- Connections use the pinned IP while keeping SNI.
- Expansion exclusions and the `max_hosts` limit.
- At the collector level, no connection is made to a denied literal or hostname.
- Validation counts only allowed targets.
- No HTTP client in the scanner; the Groq client does not follow redirects.

*`tests/integration/test_m1_fixes.py` (13):*
- **G-02 (5):** in-place update; reorder, add and remove; duplicate labels; credentials, stored validation and historical scans; tenant scoping.
- **G-08 (1):** production expiry behaviour.
- **G-09 (2):** forced ties at 4 page sizes; filtered paging.
- **G-10 (5):** collector order across random thread timings; byte-identical outputs; PQ tie-break; CBOM content across two full scans; ad-hoc scan with a repeated provider.

**Modified:** 3 existing test files (listed in §1). Setup changed only; no assertion was weakened.

## 4. Test results

| Run | Result |
|---|---|
| Before M1 (project venv) | **141 passed, 5 skipped** |
| After M1, complete suite | **203 passed, 5 skipped** (141 original + 62 new), twice in a row |
| Contract tests (all 35 operations, auth matrix, OpenAPI schemas, engine behaviour, licence) | **5 passed** |
| New G-10 tests run against the pre-M1 collector | **fail**, as expected (confirms the tests detect the defect) |

The 5 skipped tests are the opt-in live-provider tests (`tests/live`). They need real cloud credentials and network access, which the rules exclude from automated runs, so they were not run.

### 4.1 One failure during development (fixed in a test, not in app code)
The first complete run gave 202 passed and 1 failed: the regression snapshot test, which fails only when run after the new tests.

- **Cause:** a new G-02 test changed `exposure` on the shared module-level `FIXTURE_PROVIDERS` settings dict, which `fixture_provider_payload()` returns by reference. Later scans therefore ran with "internet" exposure.
- **Fix:** the test now deep-copies the payload.
- Application code was not involved.

## 5. Contract differences before and after

The pre-M1 baseline is compared with the post-M1 code using the M0 harness:

| Snapshot | Breaking | Additive |
|---|---|---|
| `api_responses` (90 steps, 35 operations) | **1:** `configurations.put.behaviour.provider_config_ids_changed: true → false` (G-02, **approved**) | none |
| `auth_matrix` | none | none |
| `openapi_schema` | none | none |
| `engine_behaviour` | none | none |
| `license_contract` | none | none |

**Harness note:** the first comparison also showed a difference at `assets.get`. Cause:
- The step fetched "`items[0]` of the asset list".
- The first two assets share the same `asset_type` and `asset_name` (a 3DES asset from the host collector and one from the application collector). Before M1 their relative order was undefined; with G-09 it is defined by `asset_id`, so the step fetched a *different* asset.

The step now fetches the baseline asset `ast-923037cd06c47d734f55` by ID. Its response matches the pre-M1 snapshot exactly, field for field. The list snapshot (sort-key sequence and membership) is unchanged.

The only line changed in `api_responses.json` is the approved G-02 value; `diff` against `snapshots_pre_m1/` confirms this.

## 6. Unintended change check

- No API was removed or renamed, and no field was removed. The OpenAPI schema is identical.
- No finding, severity, count, PQ percentage, CBOM component or report row changed. Regression and contract snapshots are identical apart from the G-02 line.
- Auth matrix: no change for any operation under any role, missing or invalid token, or other-tenant access.
- Cloud, host, application, Kubernetes, database and Snowflake collectors: not modified.

## 7. Remaining security concerns (not changed in M1; approval needed)

| ID | Concern | Proposal |
|---|---|---|
| **G-11** | **Git clone (application collector)** takes a user-supplied repository URL. The host is not checked against the target policy, and git follows the initial HTTP redirect (`http.followRedirects=initial`), so a URL could reach internal or metadata HTTP services. A `git` subprocess cannot pin DNS. | Allow only `https://` and `ssh://` schemes. Resolve the host and validate it with `TargetPolicy`. Pass `-c http.followRedirects=false`, which breaks repositories that rely on redirects (such as renamed GitHub repos); the user would need to supply the final URL. For SaaS deployments, optionally route clones through an egress proxy. |
| **G-12** | **Database collector** connects to a user-supplied `host:port` (psycopg/pymysql) with no target policy. | Resolve and validate with `TargetPolicy`, then pass the pinned IP as `hostaddr` (psycopg) or `host` (pymysql), keeping the name for TLS verification. |
| **G-13** | **Kubernetes kubeconfig** may point the API client at any server URL. | Validate the `server` host with `TargetPolicy` before connecting. |
| **G-14** | **Shared or SaaS deployments:** private ranges are allowed by default (needed for on-premises internal scanning). | Deployment guide: set `NETWORK_ALLOW_PRIVATE_TARGETS=false` on multi-tenant SaaS. Consider making this the default when `ENVIRONMENT=production` together with a SaaS flag, which needs a decision. |
| **G-15** | The network scanner accepts any TCP port, so within allowed ranges it can be used as a limited port prober (TLS/SSH handshakes only, read-only). | Optional `NETWORK_ALLOWED_PORTS` allow-list, as already planned for the M4 TLS scanner (`TLS_SCANNER_ALLOWED_PORTS`). |
