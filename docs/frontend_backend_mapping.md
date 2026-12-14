# Frontend → backend mapping (Stage 1 + Stage 3)

Frontend analysed: `cybersafe` (React 19 + Vite + react-router 7 + Recharts). Backend analysed: QuantumCyberSafe CBOM
(`docs/existing_backend_api_inventory.md`). Companion documents: `frontend_api_contracts.md`,
`backend_gap_analysis.md`.

## 0. Key facts about the frontend

* **No API layer exists.** There is no `fetch` or axios call anywhere. Every value comes from `src/data/mockData.js`, `src/data/copilotEngine.js`,
  hard-coded constants inside components, or local `useState`, and nothing survives a reload.
* **No authentication.** There is no login screen, no token handling, and "Sign out" only closes the menu. The user is hard-coded as "User / Quantum Sec Lead".
* **No server pagination or sorting.** Every list is filtered on the client with `useMemo`.
* **Display strings instead of typed values.** Dates look like `'Dec 9, 2026 • 14:32'` and numbers like `'1,248'`, `'92%'` or `cvss: '9.3'`. The backend
  returns ISO-8601 UTC timestamps and real numbers, and the frontend formats them.
* **Repeated hard-coded posture numbers.** Values such as 1,248 assets, 326 vulnerable, 18 critical, 72 %, 87 % and "Dec 16" appear in the KPI cards, the donut chart,
  the Copilot text, the report modal and the header alerts. They must all come from one backend source: the scan summary
  and PQ readiness data.
* **Simulations that look like infrastructure changes.** None of these touches real infrastructure today, but each would if wired literally, so the backend will offer assessment, planning or simulation only:
  * PQC "Execute Simulated Migration" and "Instant Rollback Snapshot"
  * Crypto Agility "Simulate Policy Hot-Swap"
  * Security Policies "Enforce" mode and the enable switch ("blocks deployment")
  * Threat Intel "Queue Mitigation Playbook"
  * Remediation Center "automated PR workflows" (navigation text only)
  * Activity-log entries describing key rotation, certificate renewal and provisioning
* **Placeholder routes (5).** `/cryptographic-assets`, `/supply-chain`, `/attack-surface`, `/key-intelligence` and `/remediation-center`
  render `PlaceholderPage`, which has no fields. Their contracts are designed from the navigation descriptions plus the
  data the backend actually collects.
* **Global widgets.** `AiSecurityCopilot` (with `RemediationModal`) is mounted on every page by `Layout`. `ExecutiveReportModal` is
  opened from the Overview compliance widget, from NIST Compliance and from Audit & Reports.
* **Fake data that must not be carried over.** All mock data is synthetic, and the threat feed in particular is fabricated: unverifiable CVE IDs, invented
  `QADV-`/`HNDL-` ID schemes, CVSS scores on non-CVE items, and no references. None of it will be loaded into the backend.

## 1. Status legend

| Status | Meaning |
|---|---|
| **Implemented** | An existing endpoint already returns the data. At most the frontend needs to map field names. |
| **Partially implemented** | The data exists in the backend (persisted assets, findings, PQ readiness, summary), but a projection, aggregation, filter or small new endpoint is needed. |
| **Missing** | A new capability is needed: new service logic, and possibly new tables. |
| **Requires frontend change** | The UI shows something the backend cannot truthfully provide (fabricated, unobservable or infrastructure-mutating), so the UI must change. |
| **Not in Phase 1 scope** | The read-only Phase 1 product deliberately excludes it, or no collector exists for it. |

Notation used in the tables:

* `{scan}` means the path segment `/api/v1/scans/{scan_id}` and also accepts the proposed alias `latest`, which resolves to the newest
  finished (`completed` or `partial`) scan of the tenant. See the contracts document, §1.3.
* "NEW" marks an endpoint that does not exist yet.

---

## 2. Screen-by-screen mapping

### 2.1 Overview (`/`): `Overview.jsx` plus 5 widgets

Frontend data and actions:
* **Hero:** readiness % ring, status label, delta, and a "View Details" link to the Quantum Risk Analyzer.
* **5 KPI cards:** Total Crypto Assets, Quantum Vulnerable, PQC Ready %, Critical Findings, Next Review. Each card has a value and a delta.
* **QuantumRiskDonut:** Critical/High/Medium/Low, each with a % and an asset count.
* **PqcMigrationProgressWidget:** progress % and 5 milestones.
* **AttackSurfaceMap:** 7 hotspots `{region, city, ip, protocol, riskLevel, riskScore, x, y}`.
* **Algorithm preview table:** algorithm, classification, usage, risk.
* **DependencyGraphWidget:** RSA blast radius.
* **ComplianceStatusWidget:** score, label, items. Its "View Report" button opens ExecutiveReportModal.
* **Connected sources strip:** counts by status and the first 6 logos.

| Frontend data / action | Existing API | Missing API | Backend service | Status |
|---|---|---|---|---|
| Hero readiness %, label | `GET {scan}/pq-readiness` (`overall.pq_migration_readiness_pct`, `overall.label`, `reasons`) | — | `engine/pq_readiness.py` | Implemented. The frontend must handle `null` when the status is "Insufficient data". |
| Readiness delta (+12 %) | — | NEW `GET /dashboard/overview` computes it against the previous finished scan | new `services/dashboard_service.py` reading `scan_jobs.summary` | Partially implemented |
| KPI Total assets / Quantum vulnerable | `GET {scan}/reports/summary` (`totals.assets`, `distribution.assets_by_quantum_classification`) | aggregated in `/dashboard/overview` | `reports/summary.py` | Implemented (data). Partially implemented (single call). |
| KPI PQC Ready % | `pq-readiness.overall.pq_migration_readiness_pct` | — | pq_readiness | Implemented |
| KPI Critical findings | `summary.totals.findings_by_severity.critical` | — | summary | Implemented |
| KPI "Next Review 7 days / Dec 16" | — | no review-schedule concept exists | — | **Requires frontend change.** Replace with "Last scan" (finished_at) or "Open high+critical". Scheduling is not in Phase 1. |
| KPI deltas | — | `/dashboard/overview` (previous finished scan) | dashboard_service | Partially implemented |
| Quantum risk donut (severity split) | `summary.totals.findings_by_severity` | percentages computed in `/dashboard/overview` | summary | Implemented (data) |
| Donut "assets" per slice | — | `/dashboard/overview` counts distinct `asset_id` per max-severity | dashboard_service | Partially implemented |
| PQC migration progress % + milestones | — | NEW, derived from migration plans and rescan verification (§2.11) | new `migration_service` | Missing. The frontend's 68 % base is fabricated and must be removed: **Requires frontend change**. |
| Attack-surface hotspots | `GET {scan}/assets?asset_type=protocol` (has `exposure`, `location.host/ip/port/region`) | NEW `GET {scan}/attack-surface` | new `attack_surface_service` | Partially implemented. **No geolocation exists**, so x/y map coordinates cannot be provided truthfully: **Requires frontend change** (group by provider, region or exposure instead of a world map). |
| Algorithm preview table | `summary.algorithms`, `pq-readiness.top_quantum_vulnerable_algorithms` | NEW `GET {scan}/assets/summary` (`by_algorithm`) | new `inventory_service` | Partially implemented |
| Dependency blast radius | CBOM `dependencies` in `GET {scan}/cbom` | NEW `GET {scan}/dependency-graph?focus=…&depth=1` | new `graph_service` built on `cbom_records.document` | Partially implemented |
| Compliance widget | — | NEW `GET {scan}/compliance` (summary) | new `compliance_service` | Missing |
| Connected sources strip | `GET /scans/configurations` (providers) | NEW `GET /connectors/summary` | `configuration_service` plus a new connector view | Partially implemented |
| Single page call | — | NEW `GET /dashboard/overview?scan_id=` | dashboard_service | Missing (aggregator only, no new logic) |

### 2.2 CBOM Inventory (`/cbom-inventory`)

Frontend data and actions:
* **Table rows:** `{id, assetName, algorithm, classification(+variant), assetType, usageCount, riskLevel, standard, location, owner, lastScanned, recommendation}`.
* **4 KPIs** computed over all items.
* **Search** over id, name, algorithm, location, standard, owner and type.
* **Filters:** risk (All/High/Medium/Low) and classification.
* **Inspector panel** for the selected row.
* **CSV export** (12 columns) and a "CycloneDX" JSON export. The JSON is not valid CycloneDX.

| Frontend data / action | Existing API | Missing API | Backend service | Status |
|---|---|---|---|---|
| Asset list, search, filter by type/provider/layer/quantum class/algorithm | `GET {scan}/assets` (`q`, `asset_type`, `provider`, `layer`, `quantum_classification`, `algorithm`, paging) | — | router query, `crypto_assets` | Implemented |
| `riskLevel` per asset and the risk filter | — | additive fields `risk_level` and `max_finding_severity`, plus a `risk_level` filter on `GET {scan}/assets` | new `inventory_service.asset_risk()` (highest severity among the asset's findings) | Partially implemented |
| `usageCount` | `occurrences[]` | additive `usage_count` = `len(occurrences)` or 1 | inventory_service | Partially implemented |
| `classification` label and variant | `quantum_classification`: post_quantum, classical, quantum_vulnerable, unknown, not_assessed | — | algorithm catalogue | Implemented. **Requires frontend change**: map the 5 enum values to labels, because the frontend has only 3 and is missing "Unknown" and "Not assessed". |
| `standard` | `algorithm_family`; CBOM `oid` | additive `standard_reference` (e.g. "FIPS 203", "RFC 7748") from the catalogue where known, otherwise null | `engine/algorithms.py` (read-only lookup) | Partially implemented |
| `location` | `location{}` (account, region, host, file_path, …) | additive `location_display` string | inventory_service | Partially implemented |
| `owner` | — (not collected) | — | — | **Requires frontend change.** Show "—" or the provider/account. Ownership is not discovered in Phase 1. |
| `lastScanned` | `collection_time` | — | — | Implemented |
| `recommendation` | the asset's findings' `recommendation` | additive `related_findings[]` on asset detail | inventory_service | Partially implemented |
| Search over id/location/owner | `q` searches only name and algorithm | widen `q` to `asset_id`, `location` JSON text, `algorithm_family` (additive) | router | Partially implemented |
| KPIs (total, vulnerable, PQ, high-risk) | `summary.distribution` | NEW `GET {scan}/assets/summary` | inventory_service | Partially implemented |
| Asset detail panel | `GET {scan}/assets/{asset_id}` | additive `related_findings` | — | Implemented and extended |
| CSV export | `reports/findings.csv` exports findings, not assets | NEW `GET {scan}/assets/export?format=csv` (same filters) | new `reports/exports.assets_csv` | Missing |
| CycloneDX JSON export | `GET {scan}/cbom?download=true` (valid CycloneDX 1.6, `X-CBOM-Validation`) | — | `cbom/generator.py` | Implemented. **Requires frontend change**: call the API instead of building fake CycloneDX on the client. A full CBOM is the only valid CycloneDX output; filtered exports use JSON/CSV. |
| Pagination | `page` / `page_size` | — | — | Implemented. **Requires frontend change** to use server paging. |

### 2.3 Cryptographic Assets (`/cryptographic-assets`), placeholder

Navigation description: "registry of discovered symmetric ciphers, asymmetric keys, certificates, hashing primitives".

| Frontend data / action | Existing API | Missing API | Backend service | Status |
|---|---|---|---|---|
| Registry by primitive class | `GET {scan}/assets?asset_type=key\|certificate\|algorithm…` | `GET {scan}/assets/summary` adds `by_primitive` (symmetric / asymmetric / hash / PQ, from `algorithm_family`) | inventory_service | Partially implemented |
| Certificate metadata (subject, issuer, validity, SAN, chain position) | `certificate_metadata`, `validity_start/end` on assets | — | — | Implemented |
| Page UI | — | — | — | **Requires frontend change** (page must be built). Reuses the CBOM Inventory contracts. |

### 2.4 Dependency Graph (`/dependency-graph`)

Frontend data and actions:
* **Nodes:** `{id, label, tier, status, x, y, detail}`.
* **Edges:** `{from, to, type: Uses|Depends on|At Risk}`.
* **Edge-type filter**, plus a node side panel showing connected edges.

| Frontend data / action | Existing API | Missing API | Backend service | Status |
|---|---|---|---|---|
| Nodes and edges from real dependencies | CBOM `components` and `dependencies` (asset → algorithm, certificate → public-key and signature algorithm, protocol → suites) in `cbom_records.document` | NEW `GET {scan}/dependency-graph?edge_type=&focus=&depth=&provider=&layer=` | new `graph_service` (reads the stored CBOM and invents no edges) | Partially implemented |
| Edge types `Uses` / `Depends on` | the CBOM edge kind is implied by component types | mapping: asset → algorithm = `uses`; certificate → key or signature algorithm, protocol → cipher suite = `depends_on` | graph_service | Partially implemented |
| Edge type `At Risk` | — | not a relationship type. Returned as the boolean `at_risk` on an edge whose target is quantum-vulnerable or has high/critical findings. | graph_service | **Requires frontend change**: treat it as a flag, not a type. |
| Tiers Application / Service / Client / Data Store | — | Only tiers that are actually observed are returned: `asset` (by `asset_type`), `algorithm`, `protocol`, `library`, plus `provider`/`layer` grouping. **No application-to-service topology is discovered.** | — | **Requires frontend change** |
| x / y layout | — | not provided by the backend | — | **Requires frontend change** (client-side force or dagre layout) |
| Node status (At Risk/Critical/Exposed/Migrating/Quantum Safe) | `quantum_classification`, `exposure`, max finding severity | returned as `quantum_classification`, `exposure`, `risk_level`; `migrating` comes from an open migration plan | graph_service | Partially implemented |

### 2.5 Supply Chain (`/supply-chain`), placeholder

| Frontend data / action | Existing API | Missing API | Backend service | Status |
|---|---|---|---|---|
| Third-party crypto libraries and packages | `GET {scan}/assets?asset_type=library` (application collector parses dependency manifests: requirements, package.json, pom.xml, go.mod) | NEW `GET {scan}/supply-chain` (libraries grouped by ecosystem and package, with the algorithms they bring, repositories and file paths) | new `supply_chain_service` | Partially implemented |
| Vendor / SDK risk scoring, SBOM vulnerability correlation | — | no vulnerability database and no SBOM ingestion | — | Not in Phase 1 scope |
| Page UI | — | — | — | **Requires frontend change** (page must be built) |

### 2.6 Connectors (`/connectors`)

Frontend data and actions:
* **Connector objects:** 12 connectors `{id, name, shortCode, category, status, description, scope[], assetsDiscovered, lastSynced, environment, authFields[]}`.
* **4 KPIs:** total, connected, attention, discovered assets.
* **Search, plus category and status filters.**
* **Actions:**
  * Sync All
  * per-card Sync
  * Enable/Disconnect
  * Configure modal (auth fields, scope checkboxes, Test Connection, Save & Sync)
  * Add Custom Connector

| Frontend data / action | Existing API | Missing API | Backend service | Status |
|---|---|---|---|---|
| Connector list | `GET /scans/configurations` (providers nested in configurations) | NEW `GET /connectors` (flat view: one connector per `ProviderConfiguration`) and `GET /connectors/summary` | `configuration_service` plus a new `connector_service` (view only, no new entity) | Partially implemented |
| Connector catalogue, auth fields, scopes | `schemas/providers.py` (per-provider auth methods and secret fields) | NEW `GET /connector-types` (field schema with a `secret: true` flag, generated from the Pydantic models) | connector_service | Partially implemented |
| Create or configure a connector, with secure credentials | `POST/PUT /scans/configurations` (Fernet-encrypted, never returned) | NEW `POST /connectors`, `PUT /connectors/{id}`, `DELETE /connectors/{id}`. These update **one** `ProviderConfiguration` in place. The existing PUT replaces every provider row and regenerates its IDs (see the gap analysis, G-02). | new single-provider functions in `configuration_service` that reuse `split_credentials`, `store_credentials` and `_check_allowed` | Partially implemented |
| Test connection | `POST /scans/validate-credentials` (inline or stored) | NEW `POST /connectors/{id}/test` (thin wrapper over `validate_stored`) | `configuration_service.validate_stored` | Implemented (logic) |
| Status Connected / Attention / Not Connected | `credentials_last_validated_at`, `provider_runs.status` | derived status in the connector view (rules in the contracts, §4) | connector_service | Partially implemented |
| `assetsDiscovered`, `lastSynced` | `provider_runs.assets_found`, `finished_at` (`provider_config_id` is stored on the run) | connector view | connector_service | Partially implemented |
| Sync now / Sync all active | `POST /scans {configuration_id}` runs **all** providers in a configuration | NEW `POST /connectors/{id}/sync` and `POST /connectors/sync`. They need an additive, optional `provider_config_ids` field on `ScanCreateIn`. | `scan_runner` (unchanged), router | Partially implemented |
| Sync history | `provider_runs` (persisted, with `provider_config_id`) | NEW `GET /connectors/{id}/sync-runs` | connector_service | Partially implemented |
| Enable / Disconnect | `ProviderConfiguration.enabled` | NEW `POST /connectors/{id}/enable` and `/disable`. These change only QuantumCyberSafe configuration, never the customer system. | connector_service | Partially implemented |
| `environment` tag, selected `scope` checkboxes | — (provider `settings` are strictly validated and have no free-form field) | additive nullable column `provider_configurations.display_metadata` (JSON) | migration 0002 | Missing |
| AWS, Azure, GCP, Snowflake, Kubernetes connectors | collectors exist | — | `scanners/*` | Implemented. **Requires frontend change**: the field names differ. For example, AWS uses `role_arn`, `regions` and `auth_method`, not `accountId`/`roleArn`/`region`. Fields come from `/connector-types`. |
| Git (GitHub/GitLab) | `application` collector with `git_repositories` and `git_token` | — | `scanners/application` | Implemented (mapped to `application`) |
| Cloudflare | `network` collector can TLS-probe edge hostnames; there is no Cloudflare API collector | — | network | Partially implemented (TLS only). Cloudflare API is Not in Phase 1 scope. |
| SAP, HashiCorp Vault, Okta, Docker registry, Jenkins | — no collectors | — | — | **Not in Phase 1 scope.** Listed in `/connector-types` as `available: false`. |
| Host, Database (PostgreSQL/MySQL), Network connectors | collectors exist | — | — | Implemented, but **missing from the frontend catalogue**: **Requires frontend change** |
| Custom connector (arbitrary URL and token) | — | — | — | **Requires frontend change / Not in Phase 1.** There is no generic collector, and polling arbitrary URLs is an SSRF risk. The closest real option is a `network` connector with explicit targets. |
| Secrets in `authFields[].defaultValue` (mock) | API never returns secrets | — | — | **Requires frontend change.** Password fields must render empty with a "configured" indicator. |

### 2.7 Quantum Risk Analyzer (`/quantum-risk-analyzer`)

Frontend data and actions:
* **3 targets:** `{name, environment, endpoints, dataShelfLifeYears, migrationYears, qDayHorizonYears, overallScore, riskTier, algorithms[], findings[]}`.
* **Sliders:** X 1–20, Y 1–10, Z 3–20.
* **Mosca calculation:** `gap = X + Y − Z`.
* **Bar chart:** classical score versus "post-PQC" score, where post-PQC = score × 0.22 (fabricated).
* **"Run Vulnerability Scan":** a cosmetic progress bar.

| Frontend data / action | Existing API | Missing API | Backend service | Status |
|---|---|---|---|---|
| Targets (scopes) | `pq-readiness.by_provider` and `by_layer`; `provider_configurations` | NEW `GET {scan}/quantum-risk/scopes` (scan, provider, layer, connector; each with in-scope asset counts and algorithms) | new `quantum_risk_service` | Partially implemented |
| Mosca inputs X/Y/Z and the threat horizon | — | NEW `POST /quantum-risk/assessments`. Deterministic; returns the inputs, the formula and an explanation. The horizon defaults to the new setting `QUANTUM_THREAT_HORIZON_YEARS`. | quantum_risk_service, which reuses `pq_readiness` counts and asset classification | Missing |
| Findings per target | `GET {scan}/findings?provider=&layer=` (QS-PQ-001 "Quantum-Vulnerable Public-Key Cryptography" with HNDL threat mapping) | included in the assessment response as `finding_ids` | — | Implemented (data) |
| Numeric score and tier | — | deterministic, documented formula (contracts §7). **Needs approval** because it is a new calculation. | quantum_risk_service | Missing |
| "Post-PQC risk" bar (×0.22) | — | — | — | **Requires frontend change.** The number is fabricated. Replace it with "vulnerable assets with a planned PQ replacement" from migration plans, or drop it. |
| "Run Vulnerability Scan" | `POST /scans` | — | — | Implemented. **Requires frontend change**: start a real scan of the selected scope's connector, or remove the button. |

### 2.8 Attack Surface (`/attack-surface`), placeholder, plus the Overview map widget

| Frontend data / action | Existing API | Missing API | Backend service | Status |
|---|---|---|---|---|
| External and internal exposure of endpoints, gateways and TLS policies | assets with `exposure` (internet, network_reachable, internal, unknown), `protocol`, `location` | NEW `GET {scan}/attack-surface` (endpoints grouped by exposure, provider and region, with protocol versions, weakest suite, certificate status, finding counts and risk level) | new `attack_surface_service` | Partially implemented |
| Endpoint risk score 0–100 | — | `risk_level` from the highest finding severity. A numeric score is offered only if the quantum-risk formula is approved; it will not be invented separately. | — | Partially implemented |
| Geo map coordinates | — | — | — | **Requires frontend change.** There is no geo-IP. Cloud `region` is known for cloud assets only. |
| VPN concentrators | — | no IKE/IPsec probing | — | Not in Phase 1 scope |

### 2.9 Threat Intelligence (`/threat-intelligence`)

Frontend data and actions:
* **Advisories:** `{id, category, severity, cvss, published, title, affected, source, summary, mitigation}`.
* **Search, plus category and severity filters, and a detail panel.**
* **Buttons:** "Sync Feeds" (only sets a timestamp) and "Queue Mitigation Playbook".

| Frontend data / action | Existing API | Missing API | Backend service | Status |
|---|---|---|---|---|
| Sourced advisories with references | The threat registry (`engine/findings/threats.py`) holds **real** references: NIST SP 800-131A/57/52, IR 8547, FIPS 203/204/186-5, RFC 8996/7568/7465/7457/5280/8725/9142, SHAttered, Logjam, Sweet32, OWASP. It is marked server-side and confidential and is not exposed. | NEW `GET /threat-intelligence/advisories` (filters `q`, `category`, `severity`, `algorithm`) and `GET /threat-intelligence/advisories/{id}`. Served from a **curated, versioned, source-referenced catalogue** (new data file), not from the confidential rule registry. | new `threat_intel_service` plus `app/intel/advisories.v1.json` | Missing |
| Affected algorithms → the tenant's affected assets | assets and findings | `affected_asset_count` and `affected_finding_ids` per advisory, matched against `{scan}` | threat_intel_service | Missing |
| CVSS on non-CVE items, fabricated CVE IDs | — | `cvss` only where an authoritative CVSS vector exists, otherwise `null` | — | **Requires frontend change** (handle null CVSS; no fabricated data) |
| "Sync Feeds" (live NVD or vendor feeds) | — | Optional NVD API ingestion. It makes outbound calls and needs approval. Phase 1 returns `catalog_version` and `catalog_updated_at`. | — | Not in Phase 1 scope (live feeds). **Requires frontend change** (show the catalogue version). |
| "Queue Mitigation Playbook" | — | becomes "Track in Remediation Center": `PUT /findings/{finding_id}/triage` on the matching findings. Nothing is executed. | remediation_service | Missing (tracking only). **Requires frontend change** (relabel). |

### 2.10 Key Intelligence (`/key-intelligence`), placeholder

| Frontend data / action | Existing API | Missing API | Backend service | Status |
|---|---|---|---|---|
| Key lifecycle: type, size, state, manager, protection level, created/expires, rotation policy | `GET {scan}/assets?asset_type=key` (`key_metadata`, `rotation_policy`, `validity_*`) | NEW `GET {scan}/key-intelligence` (summary: by protection level, by key manager, rotation enabled/disabled/unknown, expiring ≤ N days, quantum class, related QS-KEY findings) | new `key_intel_service` | Partially implemented |
| Rotation cadence | `rotation_policy.rotation_interval_days`, `last_rotated` | — | — | Implemented (data) |
| Entropy quality | — | cannot be measured without key material, which is never read | — | Not in Phase 1 scope. **Requires frontend change.** |
| Page UI | — | — | — | **Requires frontend change** (page must be built) |

### 2.11 PQC Migration Center (`/pqc-migration-center`)

Frontend data and actions:
* **Candidates:** `{id, assetName, currentAlgorithm, recommendedTarget, riskLevel, endpoints, location}`.
* **3 target standards** and **5 milestones.**
* **4-step wizard:** select assets, choose a standard, run preflight, then "Execute Simulated Migration".
* **Progress:** 68 % base plus the migrated share.
* **Reset.**

| Frontend data / action | Existing API | Missing API | Backend service | Status |
|---|---|---|---|---|
| Migration candidates | quantum-vulnerable assets (`quantum_classification=quantum_vulnerable`, purpose, algorithm) and QS-PQ-001 findings | NEW `GET {scan}/pqc-migration/candidates`. `recommended_targets` is derived from the cryptographic purpose: key_exchange/encryption → ML-KEM; signature → ML-DSA / SLH-DSA. | new `migration_service` (rules from the algorithm catalogue) | Partially implemented |
| Target standards | algorithm catalogue knows ML-KEM, ML-DSA, SLH-DSA, FN-DSA and their NIST levels | NEW `GET /pqc/target-standards` (static, sourced to FIPS 203/204/205) | migration_service | Partially implemented |
| Purpose-compatible target validation | — | the plan API rejects a mismatch (e.g. ML-KEM for a signing key) with 422 | migration_service | Missing |
| Planning (wizard result) | — | NEW `POST/GET/PUT /migration-plans`, `GET /migration-plans/{id}` (draft → approved → in_progress → completed status, **recorded only**) | migration_service plus new tables `migration_plans` and `migration_plan_items` | Missing |
| Preflight | — | NEW `POST /migration-plans/{id}/preflight`: a **read-only assessment** from existing evidence (TLS 1.3 accepted?, key held in a cloud KMS?, certificate chain issuer and validity, library presence). Each check is pass, fail or unknown. | migration_service | Missing |
| "Execute Simulated Migration" | — | **Not provided.** The backend never executes a migration. | — | **Requires frontend change.** Replace it with "Save plan" or "Approve plan". |
| "Instant Rollback Snapshot" check | — | — | — | **Requires frontend change** (remove; it implies infrastructure writes) |
| Progress % and milestones | — | `GET /migration-plans/{id}/progress`. An item counts as verified only when a **later scan** shows the asset gone or using a PQ or hybrid algorithm. Milestones: inventory = a finished scan exists; assessment = PQ readiness `assessed`; plan = an approved plan exists; implementation = ≥1 item verified; validation = all items verified. | migration_service | Missing. The 68 % base value **Requires frontend change**. |
| Reset simulation | — | `DELETE /migration-plans/{id}` (draft only) | — | Missing |

### 2.12 TLS Scanner (`/tls-scanner`)

Frontend data and actions:
* **Hostname input** (strips `http://` and the path; no validation).
* **Result:** `{domain, tlsVersion, keyExchange, cipherSuites[], grade A+/A/B/D, pqcReady, certificate, scannedAt}`, plus scan history and quick targets.
* **Current behaviour:** deterministic fake results based on keywords in the hostname.

| Frontend data / action | Existing API | Missing API | Backend service | Status |
|---|---|---|---|---|
| Run a real TLS assessment | `POST /scans {providers:[{provider:"network", auth_method:"none", settings:{targets:[host], tls_ports:[443], ssh_ports:[]}}]}` already works: an ad-hoc read-only scan | NEW `POST /tls-scans {host, port}`: single target, stricter validation, **SSRF guard on resolved addresses**, per-tenant rate limit. Creates a normal `scan_jobs` row (`options.kind="tls_scanner"`). | network collector (reused), new `tls_scan_service` | Partially implemented |
| Poll status | `GET /scans/{id}/status` | — | — | Implemented |
| Result: versions accepted/rejected/not tested, cipher suites, negotiated TLS 1.3 suite, leaf certificate, trust validation | `GET /scans/{id}/assets?asset_type=protocol\|certificate` and findings | NEW `GET /tls-scans/{scan_id}` (TLS-shaped projection of the scan's assets and findings) | tls_scan_service | Partially implemented |
| `tlsVersion` (single value) | `protocol.versions_accepted[]` | `highest_version` plus the full lists | — | Partially implemented |
| `keyExchange` / `pqcReady` / hybrid X25519MLKEM768 | — | **Not observable.** Python's `ssl` cannot report the TLS 1.3 key-exchange group (documented limitation). The response returns `pq_key_exchange: "unknown"` with the limitation text. | — | **Requires frontend change** (tri-state: yes / no / unknown; never "PQC Hybrid Verified" without evidence) |
| `certificate` string | `certificate_metadata` (subject, issuer, validity, key algorithm and size, signature algorithm, SAN, self-signed, trust) | — | — | Implemented (richer) |
| Grade | — | deterministic grade from the endpoint's existing findings (contracts §8.4). **Needs approval** because it is a new calculation. | tls_scan_service | Missing |
| History | `GET /scans?…` | NEW `GET /tls-scans` (scans where `options.kind = tls_scanner`, paginated) | — | Partially implemented |
| Quick targets with fictitious hosts | — | — | — | **Requires frontend change** (remove fictitious hostnames) |

### 2.13 Crypto Agility (`/crypto-agility`)

Frontend data and actions:
* **Systems:** `{system, layer, abstraction, agilityScore, hotSwapReady, activeProfile}`.
* **3 policy profiles:** hybrid, pure-pqc, classical.
* **Enterprise agility score:** the mean of the system scores.
* **"Simulate Policy Hot-Swap".**

| Frontend data / action | Existing API | Missing API | Backend service | Status |
|---|---|---|---|---|
| Profile definitions | — | NEW `GET /crypto-agility/profiles` (static, sourced: hybrid ML-KEM per IR 8547, CNSA 2.0 pure PQC, classical transitional) | new `agility_service` | Missing |
| Per-system agility assessment | Evidence exists for keys in a managed KMS versus key files or hard-coded keys, rotation policies, protocol endpoints that offer TLS 1.3 / several suites, centrally configured TLS policies (ELB/App Gateway SSL policies, Istio), and library usage | NEW `GET {scan}/crypto-agility`: deterministic **indicators** per provider and layer, with evidence asset IDs and a documented score (contracts §11). "Systems" = connector/provider + layer, because application-level systems are not discovered. | agility_service | Missing (new calculation; **needs approval**) |
| Abstraction layer (BoringSSL+OQS, PKCS#11 driver, …) | — | not discovered | — | **Requires frontend change** |
| Readiness comparison against a profile | — | NEW `POST {scan}/crypto-agility/compare {profile_ids[]}`: a what-if that counts assets compliant, non-compliant or unknown under each profile | agility_service | Missing |
| "Simulate Policy Hot-Swap" | — | **Not provided** as an action. The comparison endpoint above is the read-only substitute. | — | **Requires frontend change** |

### 2.14 Remediation Center (`/remediation-center`), placeholder, plus the Copilot's RemediationModal

| Frontend data / action | Existing API | Missing API | Backend service | Status |
|---|---|---|---|---|
| Prioritised findings with guidance | `GET {scan}/findings` (sorted by severity), `GET {scan}/recommendations` (Groq or deterministic, with provenance), `POST …/recommendations/generate` | NEW `GET {scan}/remediation` (findings joined with their recommendation and triage state; filters `severity`, `triage_status`, `owner`, `overdue`) | new `remediation_service` | Partially implemented |
| SLA tracking, owner, due date, accepted risk | — | NEW `PUT /findings/{finding_id}/triage` and `GET /findings/{finding_id}/triage`. Keyed by tenant and the **stable** finding_id, so it carries across scans. New table `finding_triage`. Audited. | remediation_service | Missing |
| "Fixed" verification | stable finding IDs across scans | `verified_resolved` = the finding is absent from a later scan covering the same provider | remediation_service | Missing |
| Remediation plan modal (RSA / ECDSA / TLS 1.2 cards) | QS-PQ-001, QS-TLS-*, QS-CRYPTO-* findings and recommendations | grouped by `algorithm` in `/remediation?group_by=algorithm` | remediation_service | Partially implemented |
| "Automated PR workflows", auto-remediation | — | — | — | **Not in Phase 1 scope** (writes to customer repositories) |

### 2.15 NIST Compliance (`/nist-compliance`)

Frontend data and actions:
* **Summary:** `{score, label, nextAuditDate, items[]}`.
* **Controls:** `{id, framework, control, coverage %, status Compliant|In Progress, evidence}`.
* **Status filter.**
* **KPIs:** "Controls Verified 4/5" and "Aligned", both hard-coded.
* **Executive Report button.**

| Frontend data / action | Existing API | Missing API | Backend service | Status |
|---|---|---|---|---|
| Framework and control catalogue (FIPS 203/204/205, SP 800-131A, SP 800-52, IR 8547, CNSA 2.0) | references exist in the threat registry | NEW `GET /compliance/frameworks` (versioned static catalogue; every control has a source reference and deterministic check definitions) | new `compliance_service` plus `app/compliance/controls.v1.json` | Missing |
| Control status, coverage, evidence references, gaps | assets, findings, PQ readiness | NEW `GET {scan}/compliance` (summary and controls) and `GET {scan}/compliance/controls/{control_id}`. Status is one of `aligned`, `partially_aligned`, `not_aligned`, `insufficient_evidence`, `not_applicable`. Evidence = asset IDs, finding IDs and evidence IDs. | compliance_service | Missing |
| Score | — | `score_pct` = aligned controls / assessable controls. `null` when there is insufficient evidence. | compliance_service | Missing |
| Status values "Compliant" / "In Progress" | — | — | — | **Requires frontend change.** Use the 5 statuses above. The platform reports alignment from observed evidence; it does not certify compliance. |
| `nextAuditDate` | — | no audit scheduling | — | **Requires frontend change** / Not in Phase 1 scope |
| Export | — | `GET {scan}/compliance/export?format=csv\|json\|html` | compliance report generator | Missing |

### 2.16 Audit & Reports (`/audit-reports`)

Frontend data and actions:
* **3 templates:** `{id, title, format, cadence, lastGenerated, scope, summary}`.
* **Buttons:** "PDF" (fake, nothing downloads), "CSV" (one metadata row), "Preview Executive Report".

| Frontend data / action | Existing API | Missing API | Backend service | Status |
|---|---|---|---|---|
| Report catalogue | report types per scan in `report_records` | NEW `GET /reports/templates` (static), and `GET {scan}/reports` (available reports for the scan with sha256, size and generated_at) | `reports/*` | Partially implemented |
| Executive posture report: HTML | `GET {scan}/reports/html` (standalone, sections A–G) | — | `reports/html.py` | Implemented |
| CBOM attestation: CycloneDX JSON | `GET {scan}/cbom?download=true` | — | `cbom/*` | Implemented |
| Findings CSV / JSON | `GET {scan}/reports/findings.csv`, `findings.json` | — | `reports/exports.py` | Implemented |
| Summary JSON | `GET {scan}/reports/summary` | — | `reports/summary.py` | Implemented |
| NIST readiness report | — | `GET {scan}/compliance/export?format=…` | compliance_service | Missing |
| Asset inventory CSV | — | `GET {scan}/assets/export?format=csv` | — | Missing |
| PDF | — | no PDF renderer exists (would add a heavy dependency) | — | **Not in Phase 1 scope** (proposed). **Requires frontend change**: use HTML, which is print-friendly, or ask for approval to add PDF. |
| Cadence "Weekly / Daily • Automated" | licence feature `scheduled_scans` exists, but there is no scheduler | — | — | Not in Phase 1 scope. **Requires frontend change.** |
| CSV with unescaped quotes (frontend bug) | — | — | — | **Requires frontend change** (download from the API) |

### 2.17 Security Policies (`/security-policies`)

Frontend data and actions:
* **Policies:** `{id, name, framework, mode Enforce|Audit, enabled, violations, description}`.
* **KPIs:** active rules and open violations.
* **Controls:** enable toggle and mode toggle, both local only.

| Frontend data / action | Existing API | Missing API | Backend service | Status |
|---|---|---|---|---|
| Policy CRUD | — | NEW `GET/POST /security-policies`, `GET/PUT /security-policies/{id}`, `POST /security-policies/{id}/archive` | new `policy_service` plus tables `security_policies` and `security_policy_versions` | Missing |
| Policy history | — | NEW `GET /security-policies/{id}/versions`. Every change is a new immutable version and is audited. | policy_service | Missing |
| Deterministic evaluation and violation counts | assets and findings | NEW `GET {scan}/security-policies/evaluation` and `GET {scan}/security-policies/{id}/violations` (typed rule kinds: minimum key size per family, prohibited algorithms, minimum TLS version, prohibited suites, require PQ or hybrid for a purpose, certificate maximum validity, rotation required) | policy_service | Missing |
| Mode "Enforce" ("blocks deployment") | — | `mode` limited to `monitor` (evaluate and report). There is **no enforcement**. | — | **Requires frontend change** (remove Enforce, or relabel it as a severity) |
| Enable toggle | — | `PUT` with `enabled`. This affects evaluation only. | — | Missing |

### 2.18 Activity Logs (`/activity-logs`)

Frontend data and actions:
* **Entries:** `{id, timestamp, category, action, actor, target, severity}`.
* **Search** over id, action, actor, target and category.
* **Category filter.**
* **CSV export** of the filtered rows.

| Frontend data / action | Existing API | Missing API | Backend service | Status |
|---|---|---|---|---|
| Audit events | `audit_logs` written on every mutating action (`tenant.register`, `auth.login`, `user.*`, `license.activate`, `configuration.*`, `credentials.validate`, `scan.create/cancel/delete`, `recommendations.generate`). **There is no read endpoint.** | NEW `GET /activity-logs` (`q`, `category`, `action`, `actor_id`, `target_type`, `from`, `to`, paging, newest first) | new `audit_query_service` (read-only on `audit_logs`, actor joined from `users`) | Missing |
| Category | `action` prefix | mapping: `scan.*` → Scan; `configuration.*`/`connector.*`/`credentials.*` → Connector; `policy.*` → Policy Update; `migration_plan.*` → Migration Planning; `auth.*`/`user.*`/`tenant.*`/`license.*` → Access; `report.*`/`recommendations.*` → Report | — | Partially implemented |
| Severity Info / Success / Warning | — | derived `outcome` (e.g. failed validation → warning) | — | Partially implemented |
| "Key Rotation" category, rotation and renewal events | — | — | — | **Requires frontend change.** The platform does not rotate keys, and logs only its own actions. |
| Scan completion events by the "Auto-Scanner" actor | `scan_status_history` | merged as system events (actor `system`) in `/activity-logs` | audit_query_service | Partially implemented |
| CSV export | — | NEW `GET /activity-logs/export.csv` (same filters, quoting safe against CSV injection) | audit_query_service | Missing |

### 2.19 AI Security Copilot (global widget)

Frontend data and actions:
* **Chat:** messages `{role, text, highlights[], showRemediationButton}` and 3 suggested prompts.
* **Current engine:** `copilotEngine.js` matches keywords against mock data. It does not call an LLM.

| Frontend data / action | Existing API | Missing API | Backend service | Status |
|---|---|---|---|---|
| Per-finding AI guidance | `GET {scan}/recommendations`, `POST …/generate` (Groq, sanitised, validated, deterministic fallback, provenance) | — | `recommendation_service`, `ai/*` | Implemented |
| Free-form Q&A over the tenant's posture | — | NEW `POST /copilot/query {question, scan_id?}`. Sends **only aggregate, sanitised context** to Groq (counts, algorithm names, severity and PQ metrics; no names, locations or IDs). Output is validated (JSON schema, no attack-occurred claims, links restricted to known app routes, numbers must match the context). Falls back to a deterministic intent answer built from the same context. | new `copilot_service` reusing `GroqClient`, `sanitizer.scrub`, the response-validator patterns, plus a new versioned prompt in `ai/prompts.py` | Missing |
| Suggested prompts | — | NEW `GET /copilot/suggestions` (static) | copilot_service | Missing |
| Highlights and "View Details" button | — | returned as `highlights[]` and `actions[{label, route}]` | — | Missing |
| Groq failure handling | `AIUnavailable` → fallback | same pattern | — | Implemented (pattern) |

### 2.20 Executive Report (`ExecutiveReportModal`)

Frontend data and actions:
* **Compliance score, readiness, migration %, 5 KPIs, and the controls list.**
* **"Download CSV"** (real, built on the client).
* **"Download PDF"** (fake).

| Frontend data / action | Existing API | Missing API | Backend service | Status |
|---|---|---|---|---|
| Executive metrics | `summary.json`, `pq-readiness` | NEW `GET {scan}/reports/executive` (JSON: posture, KPIs, severity split, PQ readiness, compliance summary, migration progress, limitations) | new `reports/executive.py` (composes the existing summary, PQ readiness and compliance results) | Partially implemented |
| CSV download | — | NEW `GET {scan}/reports/executive.csv` (same columns as the frontend today: Section, Metric / Control, Value / Coverage, Status) | reports/executive.py | Missing |
| Board-ready document | `GET {scan}/reports/html` | — | — | Implemented |
| PDF | — | — | — | **Not in Phase 1 scope** (proposed). **Requires frontend change.** |

---

## 3. Shell and global elements

| Element | Existing API | Missing API | Status |
|---|---|---|---|
| Login, registration, token storage, 401 handling, sign-out | `POST /auth/login`, `/auth/register`, `GET /auth/me` | — | Implemented. **Requires frontend change**: there is no login page and no auth layer. |
| Header user name and role | `GET /auth/me` (`full_name`, `role`) | — | Implemented |
| Global search (assets, endpoints, threats, modules) | partly via `GET {scan}/assets?q=` | NEW `GET /search?q=` (assets, endpoints, findings and advisories; deep link with an ID). Modules are searched on the client. | Partially implemented |
| Notifications bell (3 hard-coded alerts) | — | NEW `GET /notifications` (derived from: new critical/high findings in the latest scan versus the previous one, failed or partial scans, connectors needing attention, certificates expiring) and `POST /notifications/read`. New table `notification_reads`. | Missing |
| Footer: version, "All Systems Operational", last scan, scan frequency | `/health` (liveness only, deliberately no version) | NEW `GET /system/status` (authenticated: app version, last finished scan, licence plan; `scan_frequency: null` because no scheduler) | Partially implemented |
| Scan picker (which scan the screens show) | `GET /scans` | — | **Requires frontend change** (default to `latest`) |
| Licence state | `GET /license` | — | Implemented (not shown in the UI) |

## 4. Coverage summary

| Status | Screens / features |
|---|---|
| Implemented (reuse as-is) | auth, users, licence; configurations and credential validation; scans (create, list, status, cancel, delete); assets and findings lists and detail; recommendations; CBOM CycloneDX; summary, HTML, CSV and findings-JSON reports; PQ readiness |
| Partially implemented (projection over existing data) | Overview KPIs, CBOM Inventory risk/usage/summary, Cryptographic Assets, Dependency Graph, Supply Chain, Connectors view and sync, Attack Surface, Key Intelligence, TLS Scanner, Remediation list, Executive JSON, Activity-log categories, Search, System status |
| Missing (new logic or tables) | Quantum-risk assessment, Threat-intel catalogue, Migration plans, preflight and progress, Crypto-agility indicators and comparison, NIST compliance, Security policies (CRUD, history, evaluation), Activity-log read and CSV, Finding triage, Notifications, Copilot Q&A, Asset/compliance/executive exports |
| Requires frontend change | Auth layer; enum and label mapping; server paging; null and "insufficient data" states; removing fabricated numbers (68 % base, ×0.22, Next Review, nextAuditDate, CVSS on non-CVEs); TLS PQ tri-state; graph layout and "At Risk" as a flag; no geo map; connector field schemas and secret handling; replacing Execute Migration, Hot-Swap, Enforce and Queue Mitigation; real CBOM download; building the 5 placeholder pages |
| Not in Phase 1 scope | SAP / Vault / Okta / Docker / Jenkins / custom-URL connectors; Cloudflare API; live threat feeds (NVD); entropy quality; VPN/IKE probing; vendor risk scoring; PDF rendering (proposed); scheduled scans; automated PRs, auto-remediation, key rotation, certificate replacement, migration execution and policy enforcement |
