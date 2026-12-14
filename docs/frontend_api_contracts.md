# Frontend API contracts (Stage 4 proposal, pending approval)

This document specifies every endpoint the React frontend needs. **Existing endpoints are kept exactly as they
are** (see `existing_backend_api_inventory.md`). Only three of them get *additive* changes, each listed in §2.
Every other endpoint below is new.

---

## 1. Conventions (inherited from the existing backend)

### 1.1 Base, auth, roles

- Every endpoint lives under `/api/v1` and requires `Authorization: Bearer <JWT>`.
- Roles:
  - `viewer`: may read.
  - `analyst`: may also change QuantumCyberSafe-side state (connectors, scans, plans, policies, triage).
  - `admin`: may also delete and manage users.
- Tenant isolation:
  - Every query is filtered by `principal.tenant_id`.
  - An object that belongs to another tenant returns **404 `not_found`**, never 403.

### 1.2 Response format

- **Single resource:** the JSON object itself. This matches the existing endpoints, so there is no `{data: …}` wrapper.
- **List:** the existing paged envelope.
  ```json
  {"items": [...], "page": 1, "page_size": 50, "total": 132, "pages": 3}
  ```
  - Query `page` must be ≥ 1.
  - Query `page_size` ranges from 1 to 500 and defaults to 50.
  - Sort is controlled by `sort=<field>` and `order=asc|desc`, where the field must be on each endpoint's allow-list. A field outside the list returns 422.
- **Scan-derived views** include a `scan` block so the UI can show provenance:
  ```json
  "scan": {"id": "6f1c…", "name": "prod", "status": "completed", "finished_at": "2026-12-10T08:12:44Z"}
  ```
  If the tenant has no finished scan, `scan` is `null` and collections are empty. The response is still 200, so the UI can render an empty state.
- **Timestamps** are ISO-8601 UTC.
- **Percentages** are numbers from 0 to 100 with one decimal place, or `null` when they cannot be assessed. A missing value is never sent as 0.
- **Downloads** carry `Content-Disposition: attachment; filename="…"` and `X-Content-SHA256`.

### 1.3 Scan selection (`{scan}`)

`{scan}` = `/api/v1/scans/{scan_id}` where `scan_id` is either a scan UUID or the literal **`latest`**.

- **`latest` resolves to:**
  1. the newest scan of the tenant with status `completed` or `partial`,
  2. excluding TLS-Scanner ad-hoc scans (`options.kind = "tls_scanner"`).
- **If no such scan exists:** the endpoint returns the empty form described in §1.2. The existing result endpoints keep their current behaviour (404 / 409).
- **Implementation:** this is an additive branch in `get_scan_for_tenant`. UUIDs can never equal `latest`, so existing calls are unaffected.
- **Tenant-level views** (`/dashboard/overview`, `/connectors`, `/search`, …) accept `?scan_id=` instead, with the same default.

### 1.4 Errors

Errors use the existing envelope, unchanged:

```json
{"error": {"code": "validation_failed", "message": "Request validation failed",
           "details": [{"loc": ["body","port"], "msg": "…", "type": "…"}], "request_id": "…"}}
```

| HTTP | `code` | When |
|---|---|---|
| 401 | `authentication_failed` | missing, invalid or expired token |
| 403 | `permission_denied` | role too low; licence feature missing; fixture providers disabled |
| 404 | `not_found` | missing, or belongs to another tenant |
| 409 | `conflict` | wrong state, e.g. scan not finished, plan not in `draft`, connector already syncing |
| 422 | `validation_failed` | schema or semantic validation, e.g. a target standard that does not fit the asset's purpose, or a forbidden TLS target |
| 429 | `rate_limited` | global rate limiter, or the new per-tenant TLS-scan limiter |
| 503 | `service_unavailable` | job queue unavailable |

AI failures are **never** returned as errors to the Copilot. They fall back to a deterministic answer (§17).

### 1.5 Asynchronous execution

Only **scans** run asynchronously. That covers connector sync and TLS scans, which reuse `dispatch_scan` with Celery, thread or inline backends.

- These endpoints return **202** with a `ScanOut`.
- The client polls `GET /scans/{id}/status`.
- Every other endpoint is synchronous and computed on read from persisted scan results. Evaluations are fast because they run over a single scan's rows. `summary` is already pre-aggregated.

### 1.6 Shared enumerations and frontend labels

| Backend value (`quantum_classification`) | Suggested frontend label | Badge variant |
|---|---|---|
| `quantum_vulnerable` | Quantum Vulnerable | danger |
| `post_quantum` | PQC Standard | pqc |
| `classical` | Quantum-Resistant (classical) | success |
| `unknown` | Unknown | neutral |
| `not_assessed` | Not Assessed | neutral |

`risk_level` is a **derived** value: it is the highest `severity` among the asset's findings in the same scan.

| Severity of worst finding | `risk_level` |
|---|---|
| critical | `critical` |
| high | `high` |
| medium | `medium` |
| low or informational | `low` |
| no finding | `none` |
| only unknown-severity findings | `unknown` |

It does not change any severity calculation. Frontend labels are High, Medium, Low, plus Critical, None and Unknown.

---

## 2. Additive changes to existing endpoints

These are backward compatible: new optional query parameters and new response fields. Existing fields, order and semantics are unchanged.

| Endpoint | Addition |
|---|---|
| `GET /scans/{scan_id}/assets` and `/assets/{asset_id}` | `scan_id` may be `latest`.<br>New response fields:<br>• `risk_level`<br>• `max_finding_severity`<br>• `finding_count`<br>• `usage_count` (= `len(occurrences)` or 1)<br>• `location_display`<br>• `standard_reference` (catalogue lookup, may be null)<br>New query parameters:<br>• `risk_level`<br>• `exposure`<br>• `sort` ∈ {asset_name, asset_type, algorithm, risk_level, usage_count, collection_time}, with `order`<br>`q` additionally matches `asset_id` and `algorithm_family`.<br>Detail response adds `related_findings: [{finding_id, finding_name, severity, status, recommendation}]`. |
| `GET /scans/{scan_id}/findings` | `scan_id` may be `latest`. New response field `triage` (null, or `{status, owner, due_date}`). New query parameter `triage_status`. |
| `POST /scans` (`ScanCreateIn`) | New optional field `provider_config_ids: list[str]`. When present, the scan runs only those providers of `configuration_id`. Every id must belong to that configuration, otherwise 422. |
| All other `/scans/{scan_id}/…` result endpoints | Accept `latest`. |

---

## 3. Dashboard and shell

### 3.1 `GET /dashboard/overview`

- **Purpose:** one call for the Overview page: hero, KPI cards, donut, algorithm preview, connector strip and compliance widget.
- **Query:** `scan_id` (optional, defaults to latest).
- **Auth:** viewer.
- **Async:** no.
- **Models read:** `scan_jobs` (summary), `provider_configurations`, `provider_runs`, `migration_plans`.
- **Service:** `dashboard_service.overview()`. It composes existing outputs and adds no new formulas, except deltas, which are simple differences between two existing summaries.

```json
{
  "scan": {"id": "…", "name": "prod", "status": "completed", "finished_at": "2026-12-10T08:12:44Z"},
  "previous_scan_id": "…",
  "readiness": {"status": "assessed", "label": "Assessed", "pq_migration_readiness_pct": 18.2,
                "quantum_resistant_share_pct": 71.4, "delta_pct_points": 2.1, "reasons": []},
  "kpis": {
    "total_assets": {"value": 214, "delta": 12},
    "quantum_vulnerable_assets": {"value": 41, "delta": -3},
    "pq_migration_readiness_pct": {"value": 18.2, "delta": 2.1},
    "critical_findings": {"value": 1, "delta": 0},
    "high_findings": {"value": 6, "delta": -1},
    "last_scan_finished_at": "2026-12-10T08:12:44Z"
  },
  "severity_distribution": [
    {"severity": "critical", "findings": 1, "pct": 1.6, "assets": 1},
    {"severity": "high", "findings": 6, "pct": 9.7, "assets": 5},
    {"severity": "medium", "findings": 22, "pct": 35.5, "assets": 17},
    {"severity": "low", "findings": 33, "pct": 53.2, "assets": 29}
  ],
  "algorithm_preview": [
    {"algorithm": "RSA", "key_size": 2048, "quantum_classification": "quantum_vulnerable", "asset_count": 12,
     "risk_level": "high"}
  ],
  "connectors": {"total": 6, "connected": 4, "attention": 1, "not_connected": 1, "disabled": 0},
  "compliance": {"score_pct": 60.0, "aligned": 6, "assessable": 10, "insufficient_evidence": 2},
  "migration": {"active_plan_id": "…", "verified_pct": 25.0, "milestones": [{"id": "inventory", "completed": true}]},
  "limitations": ["Network: the negotiated TLS 1.3 key-exchange group … is reported as unknown."]
}
```

- **Delta fields:** `delta` is `null` when there is no previous comparable scan.
- **Errors:**
  - 401
  - 404 if an explicit `scan_id` is not found.

### 3.2 `GET /system/status`

- **Auth:** viewer.
- **Purpose:** footer.

```json
{"app_version": "1.0.0", "api": "ok", "last_scan_finished_at": "2026-12-10T08:12:44Z",
 "scans_running": 0, "scan_frequency": null, "license": {"plan": "annual", "status": "active"}}
```

### 3.3 `GET /search`

- **Query:**
  - `q` (2–200 chars, required)
  - `scan_id`
  - `types` (CSV of `asset,endpoint,finding,advisory`)
  - `limit` (≤ 20, default 8)
- **Auth:** viewer.
- **Service:** `search_service`, which runs ILIKE queries on `crypto_assets`, `findings` and the advisory catalogue.

```json
{"q": "rsa", "results": [
  {"type": "asset", "id": "CA-…", "title": "edge-gw cert (RSA-2048)", "subtitle": "quantum_vulnerable • aws / us-east-1",
   "route": "/cbom-inventory?asset_id=CA-…"},
  {"type": "endpoint", "id": "CA-…", "title": "api.example.com:443", "subtitle": "TLS1.2 • high", "route": "/attack-surface?asset_id=CA-…"},
  {"type": "finding", "id": "CBOM-…", "title": "Weak RSA Key Size", "subtitle": "medium", "route": "/remediation-center?finding_id=CBOM-…"},
  {"type": "advisory", "id": "QSI-2024-FIPS203", "title": "FIPS 203 published", "subtitle": "pqc_standard", "route": "/threat-intelligence?id=QSI-2024-FIPS203"}]}
```

- **Errors:** 422 if `q` is too short.

### 3.4 Notifications

#### `GET /notifications`

- **Query:**
  - `unread_only` (bool)
  - paging
- **Auth:** viewer.
- **Behaviour:** notifications are derived deterministically on read. Nothing is fabricated. Each one gets a stable `id` = sha256 of (kind, subject id, scan id).
- **Kinds:**
  - `new_critical_finding`
  - `new_high_finding`: present in the latest scan but not in the previous one
  - `scan_failed`
  - `scan_partial`
  - `connector_attention`
  - `certificate_expiring`: from `validity_end` ≤ `CERT_EXPIRY_WARNING_DAYS`

```json
{"items": [{"id": "n_9a1…", "kind": "new_critical_finding", "severity": "critical",
            "title": "SSH Protocol Version 1 Enabled", "detail": "host 10.0.0.4:22", "created_at": "2026-12-10T08:12:44Z",
            "route": "/remediation-center?finding_id=CBOM-…", "read": false}],
 "unread": 3, "page": 1, "page_size": 20, "total": 3, "pages": 1}
```

#### `POST /notifications/read`

- **Body:**
  ```json
  {"ids": ["n_9a1…"]}
  ```
  or
  ```json
  {"all": true}
  ```
- **Response:** `{"updated": 3}`
- **Model:** new `notification_reads(user_id, notification_id, read_at)`.

---

## 4. Connectors

A **connector is a view over an existing `ProviderConfiguration`**. No new connector entity is created.

- `connector.id` = `provider_configurations.id`.
- New connectors are placed in the tenant's **workspace configuration**: a `ScanConfiguration` with `options.workspace = true`, created on first use. That configuration is also what "Sync all" scans.
- Connectors that live in other, user-created configurations are listed too, with their `configuration_id`.

**Derived status** (first matching rule wins):

| Status | Condition |
|---|---|
| `disabled` | `enabled = false` |
| `not_connected` | credentials are required for the auth method and none are stored |
| `syncing` | a scan containing this provider config is `queued` or `running` |
| `attention` | the last validation failed, **or** the last provider run is `failed` or `partial`, **or** credentials were never validated and the connector never synced successfully |
| `connected` | otherwise |

### 4.1 `GET /connector-types`

- **Auth:** viewer.
- **Service:** `connector_service.types()`. It is generated from `schemas/providers.py`, so the field list cannot drift from validation.

```json
{"items": [
  {"type": "aws", "name": "AWS", "category": "cloud_kms", "available": true, "logo_id": "conn-aws",
   "scopes": ["KMS", "ACM", "ELBv2 listeners / SSL policies", "CloudFront", "IAM server certificates"],
   "auth_methods": [
     {"auth_method": "assume_role", "fields": [
        {"key": "settings.role_arn", "label": "IAM role ARN", "type": "text", "required": true, "secret": false},
        {"key": "settings.regions", "label": "Regions", "type": "string_list", "required": false, "secret": false},
        {"key": "credentials.external_id", "label": "External ID", "type": "password", "required": false, "secret": true}]}]},
  {"type": "application", "name": "Git repositories", "category": "code_cicd", "available": true, "logo_id": "conn-git", "…": "…"},
  {"type": "okta", "name": "Okta", "category": "identity_edge", "available": false,
   "unavailable_reason": "No collector in Phase 1", "auth_methods": []}
]}
```

- **Available types:**
  - `azure`, `aws`, `gcp`, `snowflake`, `network`, `host`, `application`, `kubernetes`, `database`.
  - `cloudflare` is offered as a preset over `network` (edge TLS probing only).
- **Unavailable types:** `sap`, `vault`, `okta`, `docker`, `jenkins`.

### 4.2 `GET /connectors`

- **Query:**
  - `q`
  - `category`
  - `status`
  - `type`
  - paging
  - `sort` ∈ {name, status, last_synced_at, assets_discovered}
- **Auth:** viewer.

```json
{"items": [{
  "id": "pc_…", "configuration_id": "cfg_…", "type": "aws", "name": "aws-prod", "category": "cloud_kms",
  "environment": "prod-us-east-1", "scopes": ["KMS", "ACM"], "status": "connected", "enabled": true,
  "auth_method": "assume_role", "settings": {"role_arn": "arn:aws:iam::…", "regions": ["us-east-1"]},
  "credentials_configured": true, "credential_identifiers": {"role_arn": "arn:…:role"},
  "credentials_last_validated_at": "2026-12-10T07:58:00Z",
  "last_sync": {"scan_id": "…", "status": "success", "finished_at": "2026-12-10T08:10:02Z", "assets_found": 88},
  "assets_discovered": 88}], "page": 1, "page_size": 50, "total": 1, "pages": 1}
```

**Secrets are never included.** The response contains the same fields as `ProviderConfigOut`, plus the derived values.

### 4.3 `GET /connectors/summary`

```json
{"total": 6, "connected": 4, "attention": 1, "not_connected": 1, "disabled": 0, "syncing": 0,
 "assets_discovered": 312, "by_category": {"cloud_kms": 3, "code_cicd": 2, "identity_edge": 1}}
```

### 4.4 `POST /connectors`

- **Auth:** analyst.
- **Request:** follows the shape of `ProviderConfigIn`, so it is validated by the existing provider schemas.
  ```json
  {"type": "aws", "name": "aws-prod", "environment": "prod-us-east-1", "scopes": ["KMS", "ACM"],
   "auth_method": "assume_role", "settings": {"role_arn": "arn:aws:iam::123456789012:role/qsafe-read", "regions": ["us-east-1"]},
   "credentials": {"external_id": "…"}, "configuration_id": null}
  ```
- **Response:** 201 with a connector object.
- **Behaviour:**
  - Calls `configuration_service.add_provider()` (new). This reuses `split_credentials`, `store_credentials` (Fernet) and `_check_allowed`.
  - Writes the audit event `connector.create`.
- **Errors:**
  - 422 for a provider-schema violation. Input values are not echoed.
  - 403 for fixture providers when they are disabled.
  - 403 when the licence lacks the `provider:<type>` feature (checked at sync time, as today).

### 4.5 `GET /connectors/{id}` · `PUT /connectors/{id}` · `DELETE /connectors/{id}`

- **Auth:** viewer / analyst / analyst.
- **PUT body:** same as POST. If `credentials` is omitted or `{}`, the stored encrypted reference is kept.
- **Behaviour:** the provider config is updated **in place**, so the id stays stable.
- **DELETE:** removes the provider config and any orphan credential reference. It returns 409 if a scan using the connector is running.
- **Audit events:** `connector.update`, `connector.delete`.

### 4.6 `POST /connectors/{id}/test`

- **Auth:** analyst.
- **Behaviour:** wraps `validate_stored()` with read-only calls. It sets `credentials_last_validated_at` on success and writes the audit event `credentials.validate`.
- **Response:** the existing `ValidateCredentialsOut`, plus `latency_ms`.
  ```json
  {"provider": "aws", "status": "valid", "valid": true, "message": "…", "identity": {"account": "1234…9012"},
   "checks": [{"check": "sts:GetCallerIdentity", "passed": true, "detail": null}], "latency_ms": 412}
  ```

### 4.7 `POST /connectors/{id}/enable` · `POST /connectors/{id}/disable`

- **Auth:** analyst.
- **Behaviour:** toggles `provider_configurations.enabled`. This changes QuantumCyberSafe configuration only.
- **Response:** the connector object.
- **Audit event:** `connector.enable` / `connector.disable`.

### 4.8 `POST /connectors/{id}/sync` · `POST /connectors/sync`

- **Auth:** analyst.
- **Async:** **yes**.
- **Behaviour:**
  - Creates a scan through the existing path (`POST /scans` logic) with `configuration_id` set to the connector's configuration and `provider_config_ids` set to `[id]`.
  - For "sync all", it uses every enabled connector of the workspace configuration.
  - Licence checks are the same as for `POST /scans`.
- **Response:** 202 with `ScanOut`. Sync-all returns a single scan.
- **Errors:**
  - 409 if the connector is disabled, or if a sync of the same connector is already queued or running.
  - 503 if the queue is unavailable.

### 4.9 `GET /connectors/{id}/sync-runs`

- **Query:** paging.
- **Auth:** viewer.
- **Model:** `provider_runs` joined with `scan_jobs`.

```json
{"items": [{"scan_id": "…", "scan_status": "completed", "status": "success", "started_at": "…", "finished_at": "…",
            "resources_discovered": 40, "resources_inspected": 38, "resources_inaccessible": 2, "assets_found": 88,
            "message": null, "limitations": []}], "page": 1, "page_size": 20, "total": 9, "pages": 1}
```

---

## 5. Inventory (CBOM Inventory, Cryptographic Assets)

### 5.1 `GET {scan}/assets`, `GET {scan}/assets/{asset_id}`

Existing endpoints, extended as described in §2.

### 5.2 `GET {scan}/assets/summary`

- **Query:** the same filters as the list endpoint, so KPIs can follow the active filter.
- **Auth:** viewer.
- **Service:** `inventory_service.summary()`.

```json
{"scan": {"…": "…"}, "total": 214,
 "by_quantum_classification": {"quantum_vulnerable": 41, "classical": 120, "post_quantum": 3, "unknown": 9, "not_assessed": 41},
 "by_risk_level": {"critical": 1, "high": 5, "medium": 17, "low": 29, "none": 160, "unknown": 2},
 "by_asset_type": {"certificate": 22, "key": 30, "protocol": 18, "algorithm": 90, "library": 14, "…": 0},
 "by_primitive": {"asymmetric": 52, "symmetric": 48, "hash": 33, "post_quantum": 3, "other": 78},
 "by_algorithm": [{"algorithm": "RSA", "key_size": 2048, "quantum_classification": "quantum_vulnerable", "asset_count": 12, "risk_level": "high"}],
 "by_provider": {"aws": 88, "network": 40}}
```

### 5.3 `GET {scan}/assets/export`

- **Query:**
  - `format=csv|json`
  - the list filters
- **Auth:** viewer.
- **CSV columns:** `asset_id, asset_name, asset_type, algorithm, key_size, quantum_classification, classical_status, risk_level, usage_count, provider, affected_layer, location, exposure, evidence_status, collection_time, related_finding_ids`.
- **CSV safety:** values that start with `=`, `+`, `-` or `@` are prefixed with `'`.
- **JSON:** `{scan, filters, generated_at, items[]}`.
- **Full CycloneDX:** use the existing `GET {scan}/cbom?download=true`.

---

## 6. Dependency graph

### 6.1 `GET {scan}/dependency-graph`

- **Query:**
  - `edge_type=uses|depends_on`
  - `focus` (a node id or algorithm name, e.g. `RSA`)
  - `depth` (1–3, default 1 when `focus` is set)
  - `provider`
  - `layer`
  - `limit_nodes` (≤ 500, default 300)
- **Auth:** viewer.
- **Service:** `graph_service`. It reads `cbom_records.document` (`components` and `dependencies`) and joins assets for risk.
- **Rule:** only edges present in the stored CBOM are returned. No edge is inferred.

```json
{"scan": {"…": "…"}, "truncated": false,
 "nodes": [
   {"id": "crypto/asset/CA-12ab", "kind": "asset", "asset_id": "CA-12ab", "asset_type": "certificate",
    "label": "api.example.com leaf", "quantum_classification": "quantum_vulnerable", "risk_level": "medium",
    "exposure": "internet", "provider": "network", "in_migration_plan": false},
   {"id": "crypto/algorithm/9f…", "kind": "algorithm", "label": "RSA-2048", "quantum_classification": "quantum_vulnerable",
    "classical_status": "acceptable", "nist_quantum_level": 0}],
 "edges": [{"from": "crypto/asset/CA-12ab", "to": "crypto/algorithm/9f…", "type": "depends_on", "at_risk": true}],
 "legend": {"edge_types": ["uses", "depends_on"], "at_risk_rule": "target node is quantum_vulnerable or has high/critical findings"}}
```

- **Edge types:**
  - Asset/protocol to algorithm or cipher suite: `uses`.
  - Certificate to public-key or signature algorithm, and key to algorithm: `depends_on`.
- **Errors:**
  - 409 if the scan has not finished.
  - 404 if the CBOM is unavailable.

---

## 7. Quantum risk

### 7.1 `GET {scan}/quantum-risk/scopes`

- **Auth:** viewer.
- **Purpose:** the choices for the Analyzer's target selector.

```json
{"scan": {"…": "…"}, "scopes": [
  {"scope_type": "scan", "scope_id": null, "label": "Entire scan", "in_scope_assets": 120, "quantum_vulnerable": 41},
  {"scope_type": "provider", "scope_id": "aws", "label": "AWS", "in_scope_assets": 60, "quantum_vulnerable": 22,
   "top_algorithms": ["RSA-2048", "ECDSA P-256"]},
  {"scope_type": "layer", "scope_id": "network", "label": "Network", "…": "…"},
  {"scope_type": "connector", "scope_id": "pc_…", "label": "aws-prod", "…": "…"}]}
```

### 7.2 `POST /quantum-risk/assessments`

- **Auth:** viewer.
- **Async:** no.
- **Persistence:** not persisted. The assessment is computed on demand. The audit event `quantum_risk.assess` is written with the inputs only.
- **Request:**
  ```json
  {"scan_id": "latest", "scope": {"scope_type": "provider", "scope_id": "aws"},
   "data_retention_years": 10, "migration_years": 3, "threat_horizon_years": null}
  ```
- **Validation:**
  - `data_retention_years`: 0–100
  - `migration_years`: 0–50
  - `threat_horizon_years`: 1–50
  - `threat_horizon_years: null` means the configured default is used. That is the new setting `QUANTUM_THREAT_HORIZON_YEARS`, and the source is reported.
  - `scope_type` ∈ {scan, provider, layer, connector, assets}. For `assets`, pass `asset_ids` (≤ 500).
- **Service:** `quantum_risk_service.assess()`. It uses asset `quantum_classification` and `cryptographic_purpose` together with `in_pq_scope` from `engine/assessment.py`. Existing calculations are not modified.

**Proposed deterministic method (requires approval):**

Mosca timeline:

```
X = data_retention_years
Y = migration_years
Z = threat_horizon_years
hndl_gap_years      = X + Y − Z        (> 0 → confidentiality exposed: harvest-now-decrypt-later)
signature_gap_years = Y − Z            (> 0 → migration finishes after the horizon: forgery exposure)
```

Asset groups (in-scope assets only):

| Group | Definition |
|---|---|
| C (confidentiality-relevant) | quantum_vulnerable with purpose ∈ {key_exchange, encryption, key_wrapping, transport_security, data_at_rest_encryption} |
| S (authenticity-relevant) | quantum_vulnerable with purpose ∈ {signature, authentication} |
| U (undetermined) | quantum_vulnerable with purpose unknown; counted in both C and S |
| N | classified in-scope assets |

Timeline factor:

```
timeline_factor(g) = 1.0 if g > 0;  0.5 if −2 ≤ g ≤ 0 (within 2-year safety margin);  0 otherwise
```

Score and tier:

```
score = round(100 × max( timeline_factor(hndl_gap) × (|C ∪ U| / N),
                         timeline_factor(signature_gap) × (|S ∪ U| / N) ))
tier  = critical ≥ 75 · high ≥ 50 · medium ≥ 25 · low > 0 · none = 0
```

- **Insufficient data:** if PQ readiness for the scope is `insufficient_data` or `not_assessed`, then `score = null` and `tier = "insufficient_data"`.

**Response:**

```json
{"scan": {"…": "…"}, "scope": {"scope_type": "provider", "scope_id": "aws", "label": "AWS"},
 "inputs": {"data_retention_years": 10, "migration_years": 3, "threat_horizon_years": 9,
            "threat_horizon_source": "setting:QUANTUM_THREAT_HORIZON_YEARS"},
 "mosca": {"hndl_gap_years": 4, "hndl_exposed": true, "signature_gap_years": -6, "signature_exposed": false},
 "assets": {"in_scope": 60, "classified": 55, "quantum_vulnerable": 22, "confidentiality_relevant": 14,
            "authenticity_relevant": 8, "purpose_unknown": 0},
 "score": 25, "tier": "medium",
 "formula_version": "quantum-risk/1.0",
 "explanation": [
   "X + Y = 13 years exceeds the 9-year threat horizon by 4 years: data protected today by 14 quantum-vulnerable key-establishment/encryption assets could be decrypted within its retention period.",
   "Migration (3 years) completes 6 years before the horizon: signature forgery exposure is not indicated."],
 "top_algorithms": [{"algorithm": "RSA-2048", "count": 9}],
 "finding_ids": ["CBOM-…"],
 "limitations": ["Threat horizon is an input assumption, not a prediction."]}
```

**Errors:**

- 422 for invalid ranges or an unknown scope.
- 404 if the scan is not found.

---

## 8. TLS Scanner

### 8.1 `POST /tls-scans`

- **Auth:** analyst.
- **Async:** **yes**, a normal scan job.
- **Request:**
  ```json
  {"host": "www.example.com", "port": 443, "sni": null}
  ```
- **Validation and SSRF controls (`tls_scan_service`):**
  - `host` is a hostname (the existing RFC-1123 regex from `NetworkSettings`) or an IP literal. URL schemes, paths, userinfo and wildcards are rejected. Only a **single host** is allowed: no CIDR, no lists.
  - `port` must be in `TLS_SCANNER_ALLOWED_PORTS`. The default is 443, 8443, 465, 563, 636, 853, 989, 990, 993, 995, 5061, 6697.
  - The host is resolved server-side. The request is rejected with 422 `target_not_allowed` if **any** resolved address is any of:
    - loopback
    - private (RFC 1918 / ULA)
    - link-local
    - multicast
    - reserved
    - unspecified
    - CGNAT
    - in `NETWORK_DENIED_TARGETS`
  - Private targets are allowed only when `TLS_SCANNER_ALLOW_PRIVATE_TARGETS=true`, for on-premise deployments.
  - **DNS rebinding:** the probe must connect to the **validated IP**, with SNI set to the hostname. This needs a small additive option in the network collector (`pinned_addresses`), which is listed for approval as G-01.
  - Rate limit: `TLS_SCANNER_PER_TENANT_PER_MINUTE` (default 5), returning 429. The existing licence limits `max_targets_per_scan` and scans per month also apply.
  - Timeouts: the collector's `timeout_seconds` (default 4, maximum 30) per connection. The overall scan wall-clock is capped by `TLS_SCANNER_MAX_SECONDS` (default 120). No SSH probing.
- **Behaviour:** creates `scan_jobs` with `options.kind = "tls_scanner"` and an ephemeral `network` provider entry. The provider entry is `auth_method: "none"`, `targets: [host:port]`, `ssh_ports: []` and `exposure: "unknown"`.
- **Response:** 202 with `ScanOut`.

### 8.2 `GET /tls-scans`

- **Query:**
  - paging
  - `host`
- **Auth:** viewer.
- **Purpose:** history.

```json
{"items": [{"scan_id": "…", "host": "www.example.com", "port": 443, "status": "completed", "grade": "B",
            "highest_version": "TLS1.3", "finished_at": "…"}], "page": 1, "page_size": 20, "total": 4, "pages": 1}
```

### 8.3 `GET /tls-scans/{scan_id}`

- **Auth:** viewer.
- **Purpose:** returns the result as a projection of that scan's protocol and certificate assets and their findings.

```json
{"scan_id": "…", "status": "completed", "host": "www.example.com", "port": 443, "ip_address": "93.184.215.14",
 "scanned_at": "2026-12-10T09:01:12Z",
 "protocol": {"versions_accepted": ["TLS1.3", "TLS1.2"], "versions_rejected": ["TLS1.1", "TLS1.0"],
              "versions_not_tested": ["SSLv3"], "highest_version": "TLS1.3",
              "cipher_suites": ["TLS_AES_256_GCM_SHA384", "ECDHE-RSA-AES128-GCM-SHA256"],
              "weak_cipher_suites": [], "forward_secrecy": "all_suites"},
 "key_exchange": {"tls13_group": null, "pq_key_exchange": "unknown",
                  "note": "The negotiated TLS 1.3 key-exchange group is not observable with the scanner's TLS stack."},
 "certificate": {"subject": "CN=www.example.com", "issuer": "CN=…", "not_before": "…", "not_after": "…",
                 "public_key_algorithm": "RSA", "public_key_size": 2048, "signature_algorithm": "sha256WithRSAEncryption",
                 "subject_alternative_names": ["www.example.com"], "trusted": true, "self_signed": false,
                 "quantum_classification": "quantum_vulnerable"},
 "pq_ready": "no", "grade": "B", "grade_basis": ["QS-TLS-003 (low): cipher suites without forward secrecy"],
 "findings": [{"finding_id": "CBOM-…", "finding_name": "…", "severity": "low"}],
 "limitations": ["…"]}
```

**`pq_ready`:**

| Value | Condition |
|---|---|
| `yes` | PQ or hybrid key exchange **and** a PQ certificate were observed |
| `no` | a quantum-vulnerable certificate or key exchange was observed |
| `unknown` | otherwise |

With the current TLS stack, key exchange is always `unknown`. The grade is in §8.4.

### 8.4 Proposed grade (requires approval)

The grade is derived only from the existing findings for the endpoint and its certificate. Severity is never recomputed. The first matching rule wins:

| Grade | Rule |
|---|---|
| F | any critical or high finding |
| C | any medium finding, e.g. TLS 1.0/1.1 accepted, weak suites, expired or untrusted certificate, weak signature |
| B | any low finding, e.g. no-PFS suites, certificate expiring soon |
| A | no low-or-above findings and TLS 1.3 accepted |
| A− | no low-or-above findings and TLS 1.3 not accepted |
| T (`untested`) | the scan failed or the endpoint was unreachable |

- `A+` is reserved for a future version, when a hybrid PQ key exchange can be observed.

---

## 9. Threat Intelligence

### 9.1 `GET /threat-intelligence/advisories`

- **Query:**
  - `q`
  - `category` ∈ {algorithm_deprecation, protocol_deprecation, pqc_standard, cryptanalysis, quantum_threat_guidance}
  - `severity`
  - `algorithm`
  - `scan_id`
  - paging
  - `sort` ∈ {published, severity}
- **Auth:** viewer.
- **Data source:** a curated, versioned file at `app/intel/advisories.v1.json`. Every entry must have at least one authoritative `references[].url`, and the loader validates this at startup. It is seeded only with real publications, for example:
  - FIPS 203/204/205
  - NIST IR 8547 (ipd)
  - SP 800-131A Rev. 2
  - RFC 8996 (TLS 1.0/1.1)
  - RFC 7568 (SSLv3)
  - RFC 7465 (RC4)
  - SHAttered / SHA-1 is a Shambles
  - Logjam
  - Sweet32
  - CNSA 2.0 (NSA)
- **CVE entries** are added only with NVD-verified IDs.

```json
{"catalog_version": "2026.12.1", "catalog_updated_at": "2026-12-01",
 "items": [{"id": "QSI-RFC8996", "category": "protocol_deprecation", "severity": "medium", "cvss": null, "cve": null,
            "published": "2021-03-01", "title": "TLS 1.0 and TLS 1.1 formally deprecated (RFC 8996)",
            "summary": "…", "affected_algorithms": ["TLS1.0", "TLS1.1"], "source": "IETF",
            "references": [{"title": "RFC 8996", "url": "https://www.rfc-editor.org/rfc/rfc8996"}],
            "mitigation": "…", "tenant_impact": {"scan_id": "…", "affected_assets": 3, "finding_ids": ["CBOM-…"]}}],
 "page": 1, "page_size": 50, "total": 14, "pages": 1}
```

- `tenant_impact` is matched deterministically, by comparing `affected_algorithms` with asset `algorithm`, protocol versions and cipher suites in the selected scan.

### 9.2 `GET /threat-intelligence/advisories/{id}`

- **Response:** the same object, plus `affected_assets[]` (asset_id, asset_name, provider, risk_level).
- **Errors:** 404 if the advisory is not found.

Instead of "Queue mitigation", the UI calls `PUT /findings/{finding_id}/triage` (§13) for the linked findings.

---

## 10. PQC Migration Center

### 10.1 `GET /pqc/target-standards`

- **Auth:** viewer.
- **Data:** static.

```json
{"items": [{"id": "ML-KEM-768", "standard": "FIPS 203", "function": "key_establishment", "nist_level": 3,
            "suitable_purposes": ["key_exchange", "encryption", "key_wrapping", "transport_security"],
            "hybrid_options": ["X25519MLKEM768"], "reference": {"title": "FIPS 203", "url": "https://csrc.nist.gov/pubs/fips/203/final"}},
           {"id": "ML-DSA-65", "standard": "FIPS 204", "function": "signature", "nist_level": 3,
            "suitable_purposes": ["signature", "authentication"], "…": "…"},
           {"id": "SLH-DSA-SHA2-128s", "standard": "FIPS 205", "function": "signature", "…": "…"},
           {"id": "ML-KEM-1024", "standard": "FIPS 203", "function": "key_establishment", "nist_level": 5, "…": "…"}]}
```

- Size and performance overhead figures are included only with a cited source. Otherwise they are omitted.

### 10.2 `GET {scan}/pqc-migration/candidates`

- **Query:**
  - `provider`
  - `layer`
  - `risk_level`
  - `purpose`
  - `exposure`
  - paging
  - `sort` ∈ {risk_level, exposure, asset_name}
- **Auth:** viewer.

```json
{"scan": {"…": "…"}, "items": [{"asset_id": "CA-…", "asset_name": "edge-gw cert", "asset_type": "certificate",
  "current_algorithm": "RSA-2048", "cryptographic_purpose": "signature", "exposure": "internet", "risk_level": "medium",
  "location_display": "aws / us-east-1 / elbv2 …", "usage_count": 3,
  "recommended_targets": ["ML-DSA-65", "SLH-DSA-SHA2-128s"], "in_plan_id": null, "finding_ids": ["CBOM-…"]}],
 "page": 1, "page_size": 50, "total": 41, "pages": 1}
```

- **Default order:** exposure first (internet before network_reachable before internal), then risk_level, then confidentiality-relevant purposes first.

### 10.3 Migration plans (planning only; nothing is executed)

**Lifecycle:** `draft → approved → in_progress → completed | cancelled`. These states are recorded by humans. They describe the customer's own work outside QuantumCyberSafe.

| Endpoint | Auth | Purpose |
|---|---|---|
| `POST /migration-plans` | analyst | Create a plan from candidates. |
| `GET /migration-plans` | viewer | List plans. Query: `status`, paging. |
| `GET /migration-plans/{id}` | viewer | Plan detail, including items. |
| `PUT /migration-plans/{id}` | analyst | Update name, items, targets or status. Item edits are allowed only in `draft`. |
| `DELETE /migration-plans/{id}` | analyst | Draft plans only. Otherwise 409. |
| `POST /migration-plans/{id}/preflight` | analyst | Read-only readiness checks. |
| `GET /migration-plans/{id}/progress` | viewer | Verified progress, measured against a scan. |

**Create request:**

```json
{"name": "Wave 1 – internet-facing", "scan_id": "latest",
 "items": [{"asset_id": "CA-…", "target_standard": "ML-DSA-65"}], "notes": "…"}
```

- 422 if `target_standard.suitable_purposes` does not include the asset's purpose. An `unknown` purpose is allowed, with a warning.
- 422 if the asset is not quantum-vulnerable in the referenced scan.

**Plan response:**

```json
{"id": "mp_…", "name": "…", "status": "draft", "baseline_scan_id": "…", "created_by": "…", "created_at": "…",
 "items": [{"asset_id": "CA-…", "asset_name": "…", "current_algorithm": "RSA-2048", "target_standard": "ML-DSA-65",
            "verification": "pending"}]}
```

**Preflight response:**

Preflight is an assessment built from existing evidence in the baseline scan. There are no live calls.

```json
{"plan_id": "mp_…", "evaluated_at": "…", "checks": [
  {"check": "tls13_supported", "label": "Endpoint accepts TLS 1.3 (prerequisite for hybrid ML-KEM groups)",
   "asset_id": "CA-…", "result": "pass", "evidence": {"versions_accepted": ["TLS1.3", "TLS1.2"]}},
  {"check": "key_in_managed_kms", "result": "fail", "evidence": {"storage": "file"}},
  {"check": "pq_algorithm_supported_by_provider", "result": "unknown",
   "detail": "Provider support for ML-DSA in this service is not observable from scan data."}],
 "summary": {"pass": 4, "fail": 1, "unknown": 3}}
```

**Progress response:**

```json
{"plan_id": "mp_…", "evaluated_against_scan_id": "…", "items_total": 6, "items_verified": 2, "verified_pct": 33.3,
 "items": [{"asset_id": "CA-…", "verification": "verified_migrated", "observed_algorithm": "ML-DSA-65"},
           {"asset_id": "CA-…", "verification": "still_vulnerable"},
           {"asset_id": "CA-…", "verification": "not_observed", "detail": "Asset absent; provider not fully inspected"}],
 "milestones": [{"id": "inventory", "label": "Inventory", "completed": true},
                {"id": "assessment", "label": "Risk assessment", "completed": true},
                {"id": "plan", "label": "Plan approved", "completed": true},
                {"id": "implementation", "label": "≥1 item verified", "completed": true},
                {"id": "validation", "label": "All items verified", "completed": false}]}
```

**Progress rules:**

- The evaluation uses the latest finished scan after the baseline that covers the item's provider.
- `verified_migrated` requires the asset to be present with a `post_quantum` classification.
- An asset that is absent counts as verified only if its provider run was `success` (`verified_removed`). Otherwise it is `not_observed`.

**Tables:** `migration_plans` and `migration_plan_items` (new). **Audit events:** `migration_plan.create`, `migration_plan.update`, `migration_plan.status_change`, `migration_plan.delete`.

---

## 11. Crypto Agility

### 11.1 `GET /crypto-agility/profiles`

- **Auth:** viewer.
- **Data:** static. Each profile has a `requirements` list of machine-checkable rules, written in the same rule language as §15.

```json
{"items": [
  {"id": "hybrid-pqc", "label": "Hybrid PQC transition", "reference": {"title": "NIST IR 8547 (ipd)", "url": "https://csrc.nist.gov/pubs/ir/8547/ipd"},
   "requirements": [{"kind": "min_tls_version", "value": "TLS1.3", "applies_to": "protocol"},
                    {"kind": "min_key_size", "family": "RSA", "bits": 3072}]},
  {"id": "cnsa-2.0", "label": "CNSA 2.0 (pure PQC target)", "…": "…"},
  {"id": "classical-baseline", "label": "Classical baseline (SP 800-131A)", "…": "…"}]}
```

### 11.2 `GET {scan}/crypto-agility`

- **Auth:** viewer.
- **Service:** `agility_service`.
- **Groups:** one group per provider × layer, and per connector when connectors are known. Each group carries deterministic indicators and an evidence count.

**Proposed scoring (requires approval).** Each indicator is a ratio over the applicable assets in the group. The score is their unweighted mean over the *applicable* indicators. It is `null` if fewer than 2 indicators apply.

| Indicator | Ratio | Source |
|---|---|---|
| `centrally_managed_keys` | keys with `storage = kms` or `protection_level ∈ {hsm, software}` held by a cloud KMS, divided by all keys | `key_metadata` |
| `no_hardcoded_keys` | 1 − (QS-KEY-001 findings / application assets) | findings |
| `rotation_enabled` | keys with `rotation_policy.status = enabled`, divided by keys with a known rotation status | `rotation_policy` |
| `policy_driven_tls` | protocol assets configured through a named policy (`protocol.policy_name` set: ELB/App Gateway SSL policy, Istio), divided by protocol assets | `protocol` |
| `modern_protocol` | protocol endpoints accepting TLS 1.3, divided by protocol endpoints | `protocol.versions_accepted` |
| `pq_present` | at least one `post_quantum` asset in the group (0 or 1) | classification |

```json
{"scan": {"…": "…"}, "enterprise_score": 58.3,
 "groups": [{"group_id": "aws:cloud", "label": "AWS – cloud", "provider": "aws", "layer": "cloud", "score": 72.0,
             "indicators": [{"id": "centrally_managed_keys", "value": 1.0, "applicable": 12, "evidence_asset_ids": ["CA-…"]},
                            {"id": "rotation_enabled", "value": 0.5, "applicable": 12, "evidence_asset_ids": ["…"]},
                            {"id": "modern_protocol", "value": null, "applicable": 0}],
             "assets": 60}],
 "method_version": "agility/1.0"}
```

### 11.3 `POST {scan}/crypto-agility/compare`

- **Auth:** viewer.
- **Purpose:** a what-if compatibility check, replacing "hot-swap". Nothing is changed.
- **Request:**
  ```json
  {"profile_ids": ["hybrid-pqc", "cnsa-2.0"], "group_ids": null}
  ```
- **Response:**
  ```json
  {"scan": {"…": "…"}, "profiles": [{"profile_id": "hybrid-pqc", "groups": [
    {"group_id": "aws:cloud", "compliant_assets": 30, "non_compliant_assets": 22, "unknown_assets": 8,
     "violations": [{"requirement": {"kind": "min_key_size", "family": "RSA", "bits": 3072}, "asset_ids": ["CA-…"]}]}]}]}
  ```

---

## 12. NIST Compliance

### 12.1 `GET /compliance/frameworks`

- **Auth:** viewer.
- **Data:** the static, versioned control catalogue at `app/compliance/controls.v1.json`.

```json
{"catalog_version": "1.0", "frameworks": [
  {"id": "fips-203", "title": "FIPS 203 – ML-KEM", "reference": {"url": "https://csrc.nist.gov/pubs/fips/203/final"},
   "controls": [{"id": "FIPS203-KE-01", "title": "Quantum-vulnerable key establishment inventoried and planned",
                 "check": {"kind": "ratio", "numerator": "pq_or_planned_key_establishment", "denominator": "key_establishment_assets",
                           "aligned_at": 100, "partially_aligned_at": 1}}]},
  {"id": "sp800-131a", "…": "…"}, {"id": "sp800-52", "…": "…"}, {"id": "ir-8547", "…": "…"},
  {"id": "fips-204", "…": "…"}, {"id": "fips-205", "…": "…"}, {"id": "cnsa-2.0", "…": "…"}]}
```

### 12.2 `GET {scan}/compliance`

- **Query:**
  - `framework`
  - `status`
  - paging, over controls
- **Auth:** viewer.
- **Service:** `compliance_service`. Checks are deterministic functions over assets, findings and PQ readiness.

```json
{"scan": {"…": "…"}, "catalog_version": "1.0",
 "summary": {"score_pct": 60.0, "aligned": 6, "partially_aligned": 2, "not_aligned": 2, "insufficient_evidence": 2,
             "not_applicable": 1, "assessable": 10,
             "by_framework": [{"framework": "sp800-52", "aligned": 2, "assessable": 3}]},
 "items": [{"control_id": "SP80052-TLS-01", "framework": "sp800-52", "title": "TLS 1.0/1.1 not accepted",
            "status": "not_aligned", "coverage_pct": 83.3, "evaluated_assets": 18, "failing_assets": 3,
            "evidence": {"finding_ids": ["CBOM-…"], "asset_ids": ["CA-…"], "evidence_ids": ["EV-…"]},
            "gap": "3 endpoints accept TLS 1.0 or 1.1.", "reference": {"title": "NIST SP 800-52 Rev. 2", "url": "https://csrc.nist.gov/pubs/sp/800/52/r2/final"}}],
 "page": 1, "page_size": 50, "total": 13, "pages": 1,
 "disclaimer": "Alignment derived from observed scan evidence; not a certification or audit opinion."}
```

**Scoring:**

- `score_pct` = aligned / assessable × 100.
- `assessable` excludes `not_applicable` and `insufficient_evidence` controls.
- `score_pct` is `null` if `assessable` is 0.
- A control is `insufficient_evidence` when its denominator is 0, or when discovery coverage for the relevant layer is below the PQ threshold.

### 12.3 `GET {scan}/compliance/controls/{control_id}`

- **Response:** the control object, plus the full `failing_assets[]` (paged with `page` / `page_size`).

### 12.4 `GET {scan}/compliance/export`

- **Query:** `format=csv|json|html`.
- **Response:** the report as a download.
- **Persistence:** the output is generated on demand and is not stored in `report_records`, so it always reflects the current catalogue version. The catalogue version is printed in the report.

---

## 13. Remediation Center

### 13.1 `GET {scan}/remediation`

- **Query:**
  - `severity`
  - `status`
  - `triage_status` ∈ {open, in_progress, accepted_risk, false_positive, resolved_pending_verification}
  - `owner`
  - `overdue` (bool)
  - `group_by=none|algorithm|category`
  - paging
- **Auth:** viewer.
- **Service:** `remediation_service`. It joins `findings`, `ai_recommendations` and `finding_triage`.

```json
{"scan": {"…": "…"}, "items": [{"finding_id": "CBOM-…", "finding_name": "…", "severity": "high", "status": "confirmed_weakness",
  "affected_asset": {"asset_id": "CA-…", "asset_name": "…", "algorithm": "…"}, "recommendation": "…",
  "ai_recommendation": {"source": "groq", "status": "completed", "generated_at": "…", "content": {"…": "…"}},
  "triage": {"status": "in_progress", "owner": "alice@example.com", "due_date": "2027-01-15", "overdue": false,
             "updated_at": "…"},
  "first_seen_scan_id": "…", "verified_resolved": false}],
 "page": 1, "page_size": 50, "total": 62, "pages": 2}
```

### 13.2 `GET /findings/{finding_id}/triage` · `PUT /findings/{finding_id}/triage`

- **Auth:** viewer / analyst.
- **Scope:** tenant-level, keyed by the **stable** `finding_id`.
- **PUT request:**
  ```json
  {"status": "accepted_risk", "owner": "alice@example.com", "due_date": "2027-01-15", "note": "Compensating control: …"}
  ```
- **Validation:**
  - `note` must be ≤ 2000 characters and is redacted on write.
  - `due_date` must be today or later.
  - The finding must exist in at least one of the tenant's scans. Otherwise 404.
- **Model:** new `finding_triage`, with history in `finding_triage_events`.
- **Audit event:** `finding.triage`.

---

## 14. Reports and Executive Report

### 14.1 `GET /reports/templates`

- **Auth:** viewer.
- **Data:** static.

```json
{"items": [
  {"id": "executive", "title": "Executive quantum security posture", "formats": ["json", "csv", "html"]},
  {"id": "cbom", "title": "CycloneDX 1.6 CBOM", "formats": ["cyclonedx-json"]},
  {"id": "findings", "title": "Findings export", "formats": ["csv", "json"]},
  {"id": "inventory", "title": "Asset inventory", "formats": ["csv", "json"]},
  {"id": "compliance", "title": "NIST / CNSA alignment", "formats": ["csv", "json", "html"]},
  {"id": "summary", "title": "Scan summary", "formats": ["json"]}]}
```

### 14.2 `GET {scan}/reports`

Lists the reports available for the scan.

```json
{"scan": {"…": "…"}, "items": [{"template_id": "executive", "format": "html", "url": "/api/v1/scans/…/reports/html",
  "generated_at": "…", "size_bytes": 182311, "sha256": "…", "stored": true},
  {"template_id": "compliance", "format": "csv", "url": "/api/v1/scans/…/compliance/export?format=csv", "stored": false}]}
```

### 14.3 `GET {scan}/reports/executive` · `GET {scan}/reports/executive.csv`

- **Auth:** viewer.
- **Service:** `reports/executive.py`. It composes the stored `summary`, PQ readiness, compliance summary and migration progress. It does not recalculate anything.

**JSON response:**

```json
{"scan": {"…": "…"}, "generated_at": "…",
 "posture": {"pq_readiness": {"status": "assessed", "pq_migration_readiness_pct": 18.2, "quantum_resistant_share_pct": 71.4},
             "discovery_coverage_pct": 94.7, "classification_coverage_pct": 88.0},
 "kpis": [{"id": "total_assets", "label": "Total crypto assets", "value": 214}, {"…": "…"}],
 "severity_distribution": {"critical": 1, "high": 6, "medium": 22, "low": 33, "informational": 12, "unknown": 2},
 "compliance": {"score_pct": 60.0, "by_framework": ["…"]},
 "migration": {"active_plans": 1, "verified_pct": 33.3},
 "top_risks": [{"finding_id": "CBOM-…", "finding_name": "…", "severity": "high"}],
 "limitations": ["…"]}
```

**CSV:** the header is `Section,Metric / Control,Value / Coverage,Status`, the same as the current frontend export. Values are CSV-injection safe.

**HTML:** use the existing `GET {scan}/reports/html`.

**PDF:** not provided in Phase 1 (decision D-6).

---

## 15. Security Policies

**Rule kinds** are a closed set, evaluated deterministically against assets and protocol details:

- `min_key_size` with `{family, bits}`
- `prohibited_algorithms` with `{algorithms[]}`
- `min_tls_version` with `{version}`
- `prohibited_cipher_patterns` with `{patterns[]}` (matched with the existing `parse_cipher_suite`)
- `require_pq_for_purpose` with `{purposes[], allow_hybrid: true}`
- `max_certificate_validity_days` with `{days}`
- `require_rotation` with `{max_interval_days}`
- `prohibited_hash_algorithms` with `{algorithms[]}`

### 15.1 Policy CRUD

| Endpoint | Auth | Notes |
|---|---|---|
| `GET /security-policies` | viewer | Query: `q`, `enabled`, `framework`, paging. |
| `POST /security-policies` | analyst | Creates version 1. |
| `GET /security-policies/{id}` | viewer | |
| `PUT /security-policies/{id}` | analyst | Requires `expected_version`. On a mismatch it returns 409 (optimistic locking). Otherwise it creates version n+1. |
| `POST /security-policies/{id}/archive` | admin | Soft delete; the history is kept. |
| `GET /security-policies/{id}/versions` | viewer | Immutable history, including `changed_by`, `changed_at` and `change_note`. |

**Create or update request:**

```json
{"name": "Prohibit TLS below 1.2", "description": "…", "framework": "sp800-52", "severity": "high", "enabled": true,
 "mode": "monitor", "scope": {"providers": ["aws", "network"], "layers": null},
 "rules": [{"kind": "min_tls_version", "version": "TLS1.2"}], "change_note": "initial", "expected_version": 3}
```

- `mode` accepts only `"monitor"`, which means evaluate and report. Any other value returns 422. **There is no enforcement.**

**Policy response:**

```json
{"id": "pol_…", "version": 4, "name": "…", "framework": "sp800-52", "severity": "high", "enabled": true, "mode": "monitor",
 "scope": {"…": "…"}, "rules": ["…"], "created_at": "…", "updated_at": "…", "updated_by": "…", "archived": false}
```

**Tables:** `security_policies` (current pointer) and `security_policy_versions` (immutable). **Audit events:** `policy.create`, `policy.update`, `policy.enable`, `policy.disable`, `policy.archive`.

### 15.2 `GET {scan}/security-policies/evaluation`

- **Auth:** viewer.

```json
{"scan": {"…": "…"}, "evaluated_at": "…", "active_policies": 5, "total_policies": 6, "open_violations": 9,
 "items": [{"policy_id": "pol_…", "policy_version": 4, "name": "…", "enabled": true, "violations": 3,
            "evaluated_assets": 18, "result": "violations_found"}]}
```

- **`result` values:** `pass`, `violations_found`, `not_applicable` (no assets in scope), `disabled`.

### 15.3 `GET {scan}/security-policies/{id}/violations`

- **Query:** paging.
- **Response:** paged list of violations.

```json
{"items": [{"asset_id": "CA-…", "asset_name": "…", "rule": {"kind": "min_tls_version", "version": "TLS1.2"},
            "observed": {"versions_accepted": ["TLS1.1", "TLS1.2"]}, "related_finding_ids": ["CBOM-…"]}], "…": "…"}
```

---

## 16. Activity Logs

### 16.1 `GET /activity-logs`

- **Query:**
  - `q` (matches action, target_id, actor email or name)
  - `category` ∈ {access, connector, scan, report, policy, migration_planning, remediation}
  - `action`
  - `actor_id`
  - `target_type`
  - `from`, `to` (ISO)
  - paging (newest first)
- **Auth:** **analyst** (decision D-8).
- **Service:** `audit_query_service`, read-only over `audit_logs`, `users` and `scan_status_history`.

```json
{"items": [{"id": "…", "at": "2026-12-10T08:12:44Z", "category": "scan", "action": "scan.create",
            "outcome": "info", "actor": {"id": "…", "email": "alice@example.com", "name": "Alice"},
            "target": {"type": "scan", "id": "…"}, "details": {"providers": ["aws", "network"]}}],
 "page": 1, "page_size": 50, "total": 412, "pages": 9}
```

- `details` is already redacted on insert.
- `outcome` ∈ {info, success, warning}, derived from the action and details. For example, `credentials.validate` with `status ≠ valid` is a warning.
- Scan lifecycle events from `scan_status_history` (completed, failed, partial) are merged as `actor: {"id": null, "name": "system"}`.

### 16.2 `GET /activity-logs/export.csv`

- **Query:** the same filters as the list. At most 50,000 rows; above that the endpoint returns 422 asking for a narrower range.
- **Columns:** `ID,Timestamp,Category,Action,Actor,Target Type,Target ID,Outcome`. The output is quoted and CSV-injection safe.
- **Audit event:** the export itself is audited as `activity_logs.export`.

---

## 17. AI Security Copilot

### 17.1 `GET /copilot/suggestions`

- **Auth:** viewer.
- **Response:**
  ```json
  {"items": ["What is my PQ readiness?", "Which provider has the most quantum-vulnerable assets?",
             "Summarise my highest-severity findings", "What should I migrate first?"]}
  ```

### 17.2 `POST /copilot/query`

- **Auth:** viewer.
- **Licence:** AI is used only if the licence has `ai_recommendations` and Groq is configured. Otherwise the answer is deterministic.
- **Rate limit:** 10 requests per minute per user.
- **Request:**
  ```json
  {"question": "Which provider has the most quantum-vulnerable assets?", "scan_id": "latest"}
  ```
  `question` is 1–1000 characters.
- **Service:** `copilot_service`, which reuses `GroqClient`, `sanitizer.scrub`, `redact_text` and the validator patterns.

**Steps:**

1. **Sanitise the question.** Run `scrub()` on it, which removes IPs, hosts, ARNs, paths and tokens.
2. **Build the context from aggregates only.** The context contains:
   - totals and severity counts
   - PQ readiness block
   - `by_provider` / `by_layer` counts
   - top algorithms with counts
   - compliance summary
   - finding categories and names (rule-level names only)

   It **never** contains asset names, locations, identifiers or evidence values.
3. **Call Groq** with a new versioned prompt, `COPILOT_PROMPT_VERSION`. The model must return JSON `{answer, highlights[], actions[{label, route}], references[]}`.
4. **Validate the response:**
   - It must match the schema and length limits.
   - No "attack occurred" claims; the existing `_CLAIMS` regex is reused.
   - Every number in `highlights` must appear in the context.
   - `route` must be on the allow-list of frontend routes.
   - References must be https URLs.
5. **Fall back to a deterministic answer** if the call fails, times out, is rate limited or produces an invalid response. The fallback uses keyword intents (readiness, highest risk, report, algorithms, compliance, remediation) over the same context, mirroring the existing `copilotEngine.js` intents but with real data.

**Response:**

```json
{"answer": "AWS has the most quantum-vulnerable assets (22 of 41) …",
 "highlights": ["AWS: 22 quantum-vulnerable assets", "PQ migration readiness: 18.2%"],
 "actions": [{"label": "Open PQC Migration Center", "route": "/pqc-migration-center"}],
 "references": [], "source": "groq", "model": "llama-3.3-70b-versatile", "prompt_version": "copilot/1.0",
 "scan_id": "…", "generated_at": "…",
 "limitations": ["Answers are based on aggregate scan data only."]}
```

- `source` is `"deterministic"` on fallback, with `model: null`.
- Chat history is **not stored**. The audit event `copilot.query` records only a hash of the question, the source and the scan_id.
- **Errors:** 422 for an empty or too-long question. AI failures never return 5xx.

---

## 18. Endpoint index (new and extended)

| Area | Method and path | Auth | Async |
|---|---|---|---|
| Dashboard | GET `/dashboard/overview` | V | – |
| Shell | GET `/system/status` | V | – |
| Shell | GET `/search` | V | – |
| Shell | GET `/notifications` | V | – |
| Shell | POST `/notifications/read` | V | – |
| Connectors | GET `/connector-types` | V | – |
| Connectors | GET `/connectors` | V | – |
| Connectors | GET `/connectors/summary` | V | – |
| Connectors | POST `/connectors` | A | – |
| Connectors | GET `/connectors/{id}` | V | – |
| Connectors | PUT `/connectors/{id}` | A | – |
| Connectors | DELETE `/connectors/{id}` | A | – |
| Connectors | POST `/connectors/{id}/test` | A | – |
| Connectors | POST `/connectors/{id}/enable` | A | – |
| Connectors | POST `/connectors/{id}/disable` | A | – |
| Connectors | POST `/connectors/{id}/sync` | A | **yes** |
| Connectors | POST `/connectors/sync` | A | **yes** |
| Connectors | GET `/connectors/{id}/sync-runs` | V | – |
| Inventory | GET `{scan}/assets` (extended) | V | – |
| Inventory | GET `{scan}/assets/{asset_id}` (extended) | V | – |
| Inventory | GET `{scan}/assets/summary` | V | – |
| Inventory | GET `{scan}/assets/export` | V | – |
| Graph | GET `{scan}/dependency-graph` | V | – |
| Supply chain | GET `{scan}/supply-chain` | V | – |
| Attack surface | GET `{scan}/attack-surface` | V | – |
| Keys | GET `{scan}/key-intelligence` | V | – |
| Quantum risk | GET `{scan}/quantum-risk/scopes` | V | – |
| Quantum risk | POST `/quantum-risk/assessments` | V | – |
| TLS | POST `/tls-scans` | A | **yes** |
| TLS | GET `/tls-scans` | V | – |
| TLS | GET `/tls-scans/{scan_id}` | V | – |
| Threat intel | GET `/threat-intelligence/advisories` | V | – |
| Threat intel | GET `/threat-intelligence/advisories/{id}` | V | – |
| PQC | GET `/pqc/target-standards` | V | – |
| PQC | GET `{scan}/pqc-migration/candidates` | V | – |
| PQC | `/migration-plans` (CRUD) | V / A | – |
| PQC | POST `/migration-plans/{id}/preflight` | A | – |
| PQC | GET `/migration-plans/{id}/progress` | V | – |
| Agility | GET `/crypto-agility/profiles` | V | – |
| Agility | GET `{scan}/crypto-agility` | V | – |
| Agility | POST `{scan}/crypto-agility/compare` | V | – |
| Compliance | GET `/compliance/frameworks` | V | – |
| Compliance | GET `{scan}/compliance` | V | – |
| Compliance | GET `{scan}/compliance/controls/{id}` | V | – |
| Compliance | GET `{scan}/compliance/export` | V | – |
| Remediation | GET `{scan}/remediation` | V | – |
| Remediation | GET `/findings/{id}/triage` | V | – |
| Remediation | PUT `/findings/{id}/triage` | A | – |
| Reports | GET `/reports/templates` | V | – |
| Reports | GET `{scan}/reports` | V | – |
| Reports | GET `{scan}/reports/executive` | V | – |
| Reports | GET `{scan}/reports/executive.csv` | V | – |
| Policies | `/security-policies` (CRUD) | V / A / AD | – |
| Policies | GET `/security-policies/{id}/versions` | V | – |
| Policies | GET `{scan}/security-policies/evaluation` | V | – |
| Policies | GET `{scan}/security-policies/{id}/violations` | V | – |
| Activity | GET `/activity-logs` | A | – |
| Activity | GET `/activity-logs/export.csv` | A | – |
| Copilot | GET `/copilot/suggestions` | V | – |
| Copilot | POST `/copilot/query` | V | – |
| Scans | POST `/scans` (additive `provider_config_ids`) | A | **yes** |

### 18.1 Placeholder-screen contracts (summary)

**`GET {scan}/supply-chain`**

- **Query:** `ecosystem`, `q`, paging.
- **Response:** `items[{package, ecosystem (pypi|npm|maven|go|nuget), version_spec, repositories[], manifest_paths[], algorithms_provided[], quantum_vulnerable_usage, asset_ids[]}]`.
- **Source:** library assets only.

**`GET {scan}/attack-surface`**

- **Query:** `exposure`, `provider`, `risk_level`, paging.
- **Response:**
  - `summary{by_exposure, by_provider, by_region}`
  - `items[{asset_id, endpoint, host, ip_address, port, service, provider, region, exposure, highest_tls_version, weakest_cipher, certificate_quantum_classification, risk_level, finding_counts{…}}]`

**`GET {scan}/key-intelligence`**

- **Response:**
  - `summary{total_keys, by_key_type, by_protection_level, by_key_manager, rotation{enabled, disabled, unknown}, expiring_within_days{30, 90}, by_quantum_classification}`
  - `findings{QS-KEY-* counts by finding_name}`
- **Key list:** the list itself is `GET {scan}/assets?asset_type=key`.

## 19. Database changes (one additive migration, `0002`)

No existing table or column is removed or renamed.

| Change | Purpose |
|---|---|
| `provider_configurations.display_metadata` JSON (nullable) | connector `environment`, `scopes`, display name |
| new `notification_reads` (id, tenant_id, user_id, notification_id, read_at) | unique on (user_id, notification_id) |
| new `finding_triage` (id, tenant_id, finding_id, status, owner, due_date, note, updated_by, updated_at) | unique on (tenant_id, finding_id) |
| new `finding_triage_events` | triage history |
| new `migration_plans` (id, tenant_id, name, status, baseline_scan_id, notes, created_by, timestamps) | |
| new `migration_plan_items` (id, plan_id, tenant_id, asset_id, target_standard, notes) | |
| new `security_policies` (id, tenant_id, current_version, enabled, archived, timestamps) | |
| new `security_policy_versions` (id, policy_id, tenant_id, version, name, description, framework, severity, mode, scope, rules JSON, change_note, changed_by, changed_at) | |

New settings (all have safe defaults):

- `QUANTUM_THREAT_HORIZON_YEARS` (proposed default 10; decision D-3)
- `TLS_SCANNER_ALLOWED_PORTS`
- `TLS_SCANNER_ALLOW_PRIVATE_TARGETS=false`
- `TLS_SCANNER_PER_TENANT_PER_MINUTE=5`
- `TLS_SCANNER_MAX_SECONDS=120`
- `COPILOT_RATE_PER_MINUTE=10`
